"""Exercise a Windows-created ext4 filesystem and verify it on stock Linux."""
import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

PARTITION_OFFSET = 1024**2
PARTITION_SIZE = 64 * 1024**2
VHD_SIZE = 69632512
LABEL = 'WINFORMAT'
PATTERN = bytes((i * 17 + 9) % 251 for i in range(196581))
MAPPED = b'Windows formatter mapped bytes\n'
GAP = b'Windows formatter sparse tail\n'
DIRTY = b'Windows acknowledged before abrupt power loss\n'
RETURN = b'Windows read Linux and wrote back\n'
CLEAN_LINUX = b'Linux accepted the clean Windows format\n'
DIRTY_LINUX = b'Linux recovered the Windows-formatted volume\n'


def synced(path, value):
    with path.open('wb', buffering=0) as stream:
        for offset in range(0, len(value), 16384):
            part = value[offset:offset + 16384]
            if stream.write(part) != len(part):
                raise ValueError(f'Short acknowledged file write for {path.name}')
        os.fsync(stream.fileno())


def gap_bytes():
    return b'prefix' + bytes(3 * 4096 + 17 - 6) + GAP


def mapped_bytes():
    value = bytearray(b'Z' * 4096)
    value[512:512 + len(MAPPED)] = MAPPED
    return bytes(value)


def write(root, ctl):
    if os.name != 'nt':
        raise ValueError('The initial application workload must run on Windows')
    if set(p.name for p in root.iterdir()) - {'lost+found', 'System Volume Information'}:
        raise ValueError('The newly formatted root contains unexpected files')
    synced(root / 'formatted-data.bin', PATTERN)
    (root / 'formatted-data.bin').rename(root / 'formatted-renamed.bin')
    synced(root / 'formatted-map.bin', b'Z' * 4096)
    view = None
    try:
        with (root / 'formatted-map.bin').open('r+b', buffering=0) as stream:
            view = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE)
            view[512:512 + len(MAPPED)] = MAPPED
            os.fsync(stream.fileno())
            if (root / 'formatted-map.bin').read_bytes() != mapped_bytes():
                raise ValueError('Buffered reads missed the mapped write')
        # Retain the view after closing the application file handle. The later
        # final unmount must succeed after this view has also been closed.
        result = subprocess.run([str(ctl), 'unmount', 'R:'], capture_output=True, text=True)
        print(f'FORMAT_CLI_CASE active-mapped-view-unmount code={result.returncode}\n{result.stdout}{result.stderr}', flush=True)
        if result.returncode == 0 or not root.is_dir():
            raise ValueError('An active writable view did not prevent unmount while preserving R:')
        print('FORMAT_ACTIVE_VIEW_UNMOUNT_REFUSED', flush=True)
    finally:
        if view is not None:
            view.close()
    with (root / 'formatted-gap.bin').open('xb', buffering=0) as stream:
        stream.write(b'prefix')
        stream.seek(3 * 4096 + 17)
        stream.write(GAP)
        os.fsync(stream.fileno())
    from native_sparse_reads import check
    check(root / 'formatted-gap.bin', gap_bytes())
    folder = root / 'formatted-directory'
    folder.mkdir()
    for i in range(48):
        (folder / (f'{i:03d}-' + 'x' * 190 + '.txt')).touch(exist_ok=False)
    synced(folder / 'M\u00e4kinen-\u65e5\u672c-\U0001f600.txt', b'UTF-8 namespace from Windows\n')
    synced(root / 'remove-me.bin', b'temporary\n')
    (root / 'remove-me.bin').unlink()
    (root / 'remove-directory').mkdir()
    (root / 'remove-directory').rmdir()
    verify(root)
    print('FORMAT_WINDOWS_WORKLOAD_OK', flush=True)


def verify(root, *, linux_clean=False, dirty=False, linux_dirty=False, returned=False):
    expected = {'formatted-renamed.bin': PATTERN, 'formatted-map.bin': mapped_bytes(),
                'formatted-gap.bin': gap_bytes()}
    if linux_clean:
        expected['linux-clean.txt'] = CLEAN_LINUX
    if dirty:
        expected['windows-dirty.txt'] = DIRTY
    if linux_dirty:
        expected['linux-dirty.txt'] = DIRTY_LINUX
    if returned:
        expected['windows-return.txt'] = RETURN
    for name, value in expected.items():
        if (root / name).read_bytes() != value:
            raise ValueError(f'Incorrect persisted data for {name}')
    if (root / 'formatted-data.bin').exists() or (root / 'remove-me.bin').exists() or (root / 'remove-directory').exists():
        raise ValueError('A renamed or deleted entry reappeared')
    folder = root / 'formatted-directory'
    names = {f'{i:03d}-' + 'x' * 190 + '.txt' for i in range(48)}
    names.add('M\u00e4kinen-\u65e5\u672c-\U0001f600.txt')
    if {p.name for p in folder.iterdir()} != names:
        raise ValueError('Directory growth or UTF-8 names did not persist')
    if (folder / 'M\u00e4kinen-\u65e5\u672c-\U0001f600.txt').read_bytes() != b'UTF-8 namespace from Windows\n':
        raise ValueError('UTF-8 child contents changed')
    if os.name != 'nt':
        for name in expected:
            info = (root / name).stat()
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink) != (0, 0, 0o644, 1):
                raise ValueError(f'Incorrect ownership, mode or links for {name}')
        info = folder.stat()
        if info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o755 or info.st_size <= 4096:
            raise ValueError('The grown directory has incorrect metadata')
    print('Formatted volume data, namespace and ownership verified.', flush=True)


def partition_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        stream.seek(PARTITION_OFFSET)
        for _ in range(64):
            part = stream.read(1024**2)
            if len(part) != 1024**2:
                raise ValueError('Incomplete test partition')
            digest.update(part)
    return digest.hexdigest()


def refusal_tests(ctl, guid, device, system_guid):
    """All destructive requests target the host-generated private GPT test partition."""
    if os.name != 'nt':
        raise ValueError('CLI refusal checks require the disposable Windows guest')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                                  ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                               ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
    def raw_digest():
        value = hashlib.sha256()
        raw = kernel.CreateFileW(device, 0x80000000, 3, None, 3, 0, None)
        if raw == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(1024**2)
        try:
            for _ in range(64):
                actual = ctypes.c_ulong()
                if not kernel.ReadFile(raw, buffer, len(buffer), ctypes.byref(actual), None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if actual.value != len(buffer):
                    raise ValueError('Short raw partition read during refusal verification')
                value.update(buffer.raw)
        finally:
            kernel.CloseHandle(raw)
        return value.hexdigest()
    before = raw_digest()
    def invoke(label, args, success=False, message=None):
        result = subprocess.run([str(ctl), 'format', *args], capture_output=True, text=True)
        print(f'FORMAT_CLI_CASE {label} code={result.returncode}\n{result.stdout}{result.stderr}', flush=True)
        if (result.returncode == 0) != success:
            raise ValueError(f'Unexpected format result for {label}')
        if message and not re.search(message, result.stdout + result.stderr, re.IGNORECASE):
            raise ValueError(f'{label} failed without its required refusal/preview diagnostic')
    # These cases must not write even one byte. The host checks a complete partition hash.
    invoke('missing-confirmation', ['--partition-id', guid, '--label', LABEL], message='--confirm-partition')
    invoke('mismatched-confirmation', ['--partition-id', guid, '--confirm-partition',
                                     '{00000000-0000-0000-0000-000000000001}'], message='exactly match')
    invoke('unknown-partition', ['--partition-id', '{00000000-0000-0000-0000-000000000001}', '--dry-run'], message='exactly one')
    invoke('system-partition', ['--partition-id', system_guid, '--dry-run'], message='system partition.*prohibited')
    invoke('dry-run', ['--partition-id', guid, '--label', LABEL, '--dry-run'], success=True, message='Dry run:')
    handle = kernel.CreateFileW(device, 0xc0000000, 0, None, 3, 0, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        invoke('exclusive-target', ['--partition-id', guid, '--label', LABEL,
                                   '--confirm-partition', guid])
    finally:
        kernel.CloseHandle(handle)
    after = raw_digest()
    if after != before:
        raise ValueError('A refused or dry-run format changed the partition')
    print(f'FORMAT_REFUSAL_PARTITION_SHA256 {after}', flush=True)
    print('FORMAT_REFUSALS_COMPLETE', flush=True)


def mounted_refusal(root, ctl, guid):
    with (root / 'formatted-renamed.bin').open('rb') as held:
        result = subprocess.run([str(ctl), 'format', '--partition-id', guid,
                                 '--confirm-partition', guid, '--label', LABEL],
                                capture_output=True, text=True)
        print(f'FORMAT_CLI_CASE mounted-open-file code={result.returncode}\n{result.stdout}{result.stderr}', flush=True)
        if result.returncode == 0 or held.read() != PATTERN:
            raise ValueError('Formatting was allowed with an existing application handle')
    verify(root)


def noncanonical_refusal(ctl, guid):
    result = subprocess.run([str(ctl), 'format', '--partition-id', guid, '--label', LABEL,
                             '--confirm-partition', guid], capture_output=True, text=True)
    output = result.stdout + result.stderr
    print(f'FORMAT_CLI_CASE valid-noncanonical-gpt code={result.returncode}\n{output}', flush=True)
    if result.returncode == 0 or not re.search(r'canonical|GPT.*layout|partition.*table', output, re.IGNORECASE):
        raise ValueError('The valid noncanonical target lacked the expected GPT guard refusal')
    print('FORMAT_NONCANONICAL_REFUSAL_OK', flush=True)


def old_filesystem_refusal(root, ctl, guid):
    value = b'This NTFS data volume must survive refused formatting.\n'
    synced(root / 'old-filesystem.txt', value)
    with (root / 'old-filesystem.txt').open('rb') as held:
        result = subprocess.run([str(ctl), 'format', '--partition-id', guid,
                                 '--confirm-partition', guid, '--label', LABEL],
                                capture_output=True, text=True)
        print(f'FORMAT_CLI_CASE ntfs-open-file code={result.returncode}\n{result.stdout}{result.stderr}', flush=True)
        if result.returncode == 0 or held.read() != value:
            raise ValueError('The formatter replaced an NTFS volume with an application handle open')
    if (root / 'old-filesystem.txt').read_bytes() != value:
        raise ValueError('NTFS contents changed after refused formatting')
    print('FORMAT_WINDOWS_NTFS_REFUSAL_OK', flush=True)


def probe(root):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    kernel.GetFileAttributesW.restype = ctypes.c_ulong
    kernel.QueryDosDeviceW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
    kernel.QueryDosDeviceW.restype = ctypes.c_ulong
    class FindData(ctypes.Structure):
        _fields_ = [('attributes', ctypes.c_ulong), ('times', ctypes.c_ulong * 6),
                    ('sizeHigh', ctypes.c_ulong), ('sizeLow', ctypes.c_ulong),
                    ('reserved', ctypes.c_ulong * 2), ('name', ctypes.c_wchar * 260),
                    ('alternate', ctypes.c_wchar * 14)]
    kernel.FindFirstFileW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(FindData)]
    kernel.FindFirstFileW.restype = ctypes.c_void_p
    kernel.FindClose.argtypes = [ctypes.c_void_p]
    report = {}
    for path in (str(root), str(root / '.'), str(root / '..')):
        ctypes.set_last_error(0)
        value = kernel.GetFileAttributesW(path)
        report['attributes:' + path] = {'value': value, 'error': ctypes.get_last_error()}
    for letter in ('R:', 'T:'):
        buffer = ctypes.create_unicode_buffer(8192)
        ctypes.set_last_error(0)
        count = kernel.QueryDosDeviceW(letter, buffer, len(buffer))
        report['dos:' + letter] = {'count': count, 'target': buffer.value, 'error': ctypes.get_last_error()}
    data = FindData()
    ctypes.set_last_error(0)
    handle = kernel.FindFirstFileW(str(root / '*'), ctypes.byref(data))
    report['FindFirstFile'] = {'handle': handle, 'error': ctypes.get_last_error(), 'name': data.name}
    if handle != ctypes.c_void_p(-1).value:
        kernel.FindClose(handle)
    try:
        report['scandir'] = [p.name for p in root.iterdir()]
    except OSError as error:
        report['scandir'] = {'winerror': error.winerror, 'error': str(error)}
    try:
        synced(root / 'format-probe.txt', b'Native empty root create probe\n')
        report['create'] = (root / 'format-probe.txt').read_bytes().decode()
        report['scandir-after-create'] = [p.name for p in root.iterdir()]
        (root / 'format-probe.txt').unlink()
    except OSError as error:
        report['create'] = {'winerror': error.winerror, 'error': str(error)}
    print('FORMAT_ROOT_PROBE ' + json.dumps(report, sort_keys=True), flush=True)


def outside_snapshot(device):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                                  ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
    kernel.SetFilePointerEx.argtypes = [ctypes.c_void_p, ctypes.c_longlong, ctypes.c_void_p, ctypes.c_ulong]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.CreateFileW(device, 0x80000000, 3, None, 3, 0, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    digest = hashlib.sha256()
    try:
        for offset, length in ((0, PARTITION_OFFSET), (PARTITION_OFFSET + PARTITION_SIZE, 69632000 - PARTITION_OFFSET - PARTITION_SIZE)):
            buffer, count = ctypes.create_string_buffer(length), ctypes.c_ulong()
            if not kernel.SetFilePointerEx(handle, offset, None, 0) or not kernel.ReadFile(handle, buffer, length, ctypes.byref(count), None):
                raise ctypes.WinError(ctypes.get_last_error())
            if count.value != length:
                raise ValueError('Short read of the GPT/neighbor snapshot')
            digest.update(buffer.raw)
    finally:
        kernel.CloseHandle(handle)
    print('FORMAT_PREFORMAT_OUTSIDE_SHA256 ' + digest.hexdigest(), flush=True)


def fsck(image):
    result = subprocess.run(['e2fsck', '-fn', str(image)], capture_output=True, text=True)
    print(result.stdout + result.stderr, end='', flush=True)
    if result.returncode or 'Fix?' in result.stdout + result.stderr:
        raise ValueError('The formatted filesystem needs correction')


def linux(vhd, phase, physical, write_back, clean_only):
    if os.name == 'nt' or vhd.suffix.lower() != '.vhd' or vhd.stat().st_size != VHD_SIZE:
        raise ValueError('Expected the generated disposable fixed VHD under Linux')
    with tempfile.TemporaryDirectory() as tmp:
        image, root = Path(tmp) / 'partition.raw', Path(tmp) / 'mnt'
        with vhd.open('rb') as src, image.open('xb') as out:
            src.seek(PARTITION_OFFSET)
            for _ in range(64):
                block = src.read(1024**2)
                if len(block) != 1024**2:
                    raise ValueError('Incomplete formatted partition')
                out.write(block)
        with image.open('rb') as stream:
            stream.seek(1024)
            sb = stream.read(1024)
        compat, incompat, ro_compat = struct.unpack_from('<III', sb, 92)
        if struct.unpack_from('<H', sb, 56)[0] != 0xef53 or struct.unpack_from('<I', sb, 24)[0] != 2:
            raise ValueError('Formatter did not create standard 4 KiB ext4')
        if bool(ro_compat & 0x400) != (physical >= 1024):
            raise ValueError('Unexpected physical-sector metadata checksum profile')
        if compat != 0x4 or incompat & ~4 != 0xc2 or ro_compat != (0x443 if physical >= 1024 else 0x43):
            raise ValueError('The formatter or a round trip changed the intended feature profile')
        if bool(incompat & 4) != (phase == 'dirty'):
            raise ValueError('Unexpected clean/recovery state for this round trip')
        if sb[120:136].rstrip(b'\0') != LABEL.encode():
            raise ValueError('The filesystem label changed')
        # Inspect the formatter's standard journal inode directly, before Linux can
        # adapt its journal features. This profile uses one initialized extent.
        with image.open('rb') as stream:
            stream.seek(4096)
            group = stream.read(64)
            inode_table = struct.unpack_from('<I', group, 8)[0] | (struct.unpack_from('<I', group, 40)[0] << 32)
            stream.seek(inode_table * 4096 + 7 * 256)
            journal_inode = stream.read(256)
            if struct.unpack_from('<H', journal_inode, 40)[0] != 0xf30a or struct.unpack_from('<H', journal_inode, 46)[0]:
                raise ValueError('Unexpected formatted journal extent layout')
            journal_block = struct.unpack_from('<I', journal_inode, 60)[0] | (struct.unpack_from('<H', journal_inode, 58)[0] << 32)
            stream.seek(journal_block * 4096)
            journal = stream.read(4096)
        magic, kind = struct.unpack_from('>II', journal)
        journal_incompat = struct.unpack_from('>I', journal, 40)[0]
        if (magic, kind) != (0xc03b3998, 4) or journal_incompat != (0x13 if physical >= 1024 else 0x3):
            raise ValueError(f'The journal profile changed or is nonstandard: {journal_incompat:#x}')
        print(subprocess.check_output(['dumpe2fs', '-h', str(image)], stderr=subprocess.STDOUT, text=True), flush=True)
        if phase != 'dirty':
            fsck(image)
        root.mkdir()
        subprocess.run(['mount', '-t', 'ext4', '-o', 'loop,rw,noexec,nodev,nosuid', str(image), str(root)], check=True)
        try:
            verify(root, linux_clean=phase != 'clean', dirty=(phase != 'clean' and not clean_only),
                   linux_dirty=phase == 'final' and not clean_only, returned=phase == 'final')
            if phase == 'clean':
                synced(root / 'linux-clean.txt', CLEAN_LINUX)
            elif phase == 'dirty':
                synced(root / 'linux-dirty.txt', DIRTY_LINUX)
            else:
                synced(root / 'linux-final.txt', b'Linux verified the final Windows return\n')
        finally:
            subprocess.run(['umount', str(root)], check=True)
        fsck(image)
        if write_back:
            with image.open('rb') as src, vhd.open('r+b') as out:
                out.seek(PARTITION_OFFSET)
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
        print(json.dumps({'phase': phase, 'physical': physical, 'metadata_csum': bool(ro_compat & 0x400),
                          'journal_incompat': journal_incompat,
                          'linux_recovery_required': phase == 'dirty', 'write_back': write_back,
                          'partition_sha256': partition_digest(vhd)}, sort_keys=True), flush=True)
    print(f'FORMAT_LINUX_{phase.upper()}_OK', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=['write', 'verify', 'dirty', 'return', 'refusals', 'mounted-refusal', 'ntfs-refusal', 'probe', 'outside', 'noncanonical-refusal', 'linux'])
    parser.add_argument('path', type=Path)
    parser.add_argument('--ctl', type=Path)
    parser.add_argument('--guid')
    parser.add_argument('--device')
    parser.add_argument('--system-guid')
    parser.add_argument('--phase', choices=['clean', 'dirty', 'final'], default='clean')
    parser.add_argument('--physical', type=int, choices=[512, 4096], default=4096)
    parser.add_argument('--write-back', action='store_true')
    parser.add_argument('--clean-only', action='store_true')
    args = parser.parse_args()
    if args.step == 'write':
        write(args.path, args.ctl)
    elif args.step == 'refusals':
        refusal_tests(args.ctl, args.guid, args.device, args.system_guid)
    elif args.step == 'mounted-refusal':
        mounted_refusal(args.path, args.ctl, args.guid)
    elif args.step == 'noncanonical-refusal':
        noncanonical_refusal(args.ctl, args.guid)
    elif args.step == 'ntfs-refusal':
        old_filesystem_refusal(args.path, args.ctl, args.guid)
    elif args.step == 'probe':
        probe(args.path)
    elif args.step == 'outside':
        outside_snapshot(args.device)
    elif args.step == 'linux':
        linux(args.path, args.phase, args.physical, args.write_back, args.clean_only)
    else:
        verify(args.path, linux_clean=True, dirty=args.step in ('return', 'verify') and not args.clean_only,
               linux_dirty=args.step == 'return' and not args.clean_only)
        if args.step == 'dirty':
            synced(args.path / 'windows-dirty.txt', DIRTY)
        elif args.step == 'return':
            synced(args.path / 'windows-return.txt', RETURN)
