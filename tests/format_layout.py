"""Verify Windows ext4ctl output against stock Linux e2fsprogs at layout boundaries."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import uuid


ROOT = Path(__file__).resolve().parents[1]
BLOCK = 4096
GROUP = 32768 * BLOCK
MIB = 1024**2


def sparse_file(path, size):
    """Provision just this new temporary file, including for whole-SSD-sized tests."""
    import msvcrt
    with path.open('xb') as f:
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        handle = msvcrt.get_osfhandle(f.fileno())
        device_io = kernel.DeviceIoControl
        device_io.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                              ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
                              ctypes.c_void_p]
        returned = ctypes.c_ulong()
        if not device_io(handle, 0x900c4, None, 0, None, 0,
                         ctypes.byref(returned), None):  # FSCTL_SET_SPARSE
            raise ctypes.WinError(ctypes.get_last_error())
        # CRT truncate may explicitly write zeroes across the extension on Windows.
        set_info = kernel.SetFileInformationByHandle
        set_info.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
        end = ctypes.c_int64(size)
        if not set_info(handle, 6, ctypes.byref(end), ctypes.sizeof(end)):  # FileEndOfFileInfo
            raise ctypes.WinError(ctypes.get_last_error())


def read_at(stream, offset, length):
    stream.seek(offset)
    result = stream.read(length)
    if len(result) != length:
        raise ValueError(f'Short metadata read at {offset}')
    return result


def linux(distro, directory, *args):
    image = (directory / args[-1]).relative_to(ROOT).as_posix()
    result = subprocess.run(['wsl.exe', '-d', distro, '--', 'env', 'LC_ALL=C', *args[:-1], image],
                            cwd=ROOT, capture_output=True, encoding='utf-8', errors='replace')
    if result.returncode or (args[0] == 'e2fsck' and ('Fix?' in result.stdout or 'WARNING' in result.stdout)):
        raise RuntimeError(f'{args[0]} returned {result.returncode}\n{result.stdout}\n{result.stderr}')
    return result.stdout


def verify(ctl, distro, directory, size, sector):
    path = directory / 'disk.raw'
    sparse_file(path, size)
    subprocess.run([ctl, 'format', '--image', path, '--overwrite-image', '--label', 'layout-oracle',
                    '--physical-sector', str(sector), '--root-uid', '101000', '--root-gid', '202000'],
                   check=True)
    with path.open('rb') as f:
        sb = read_at(f, 1024, 1024)
        blocks = struct.unpack_from('<I', sb, 4)[0] + (struct.unpack_from('<I', sb, 336)[0] << 32)
        groups = (blocks * BLOCK + GROUP - 1) // GROUP
        if not 0 <= size - blocks * BLOCK < 3 * MIB:
            raise ValueError(f'Filesystem block count {blocks} does not cover target {size}')
        if path.stat().st_size != size or sb[56:58] != b'\x53\xef':
            raise ValueError('Image length or primary superblock magic changed')
        metadata_csum = bool(struct.unpack_from('<I', sb, 100)[0] & 0x400)
        if metadata_csum != (sector >= 1024):
            raise ValueError('Incorrect sector-dependent metadata checksum feature')
        copies = {1} if groups > 1 else set()
        for base in (3, 5, 7):
            group = base
            while group < groups:
                copies.add(group)
                group *= base
        descriptor_bytes = ((groups * 64 + BLOCK - 1) // BLOCK) * BLOCK
        primary_table = read_at(f, BLOCK, descriptor_bytes)
        for group in sorted(copies):
            backup = read_at(f, group * GROUP, 1024)
            # Backup state can intentionally omit EXT4_VALID_FS. Compare identity, layout and counts.
            if (backup[:56] != sb[:56] or backup[92:136] != sb[92:136] or
                    struct.unpack_from('<H', backup, 90)[0] != group & 0xffff or
                    read_at(f, group * GROUP + BLOCK, descriptor_bytes) != primary_table):
                raise ValueError(f'Bad sparse-super replica for block group {group}')
    header = linux(distro, directory, 'dumpe2fs', '-h', path.name)
    identity = str(uuid.UUID(bytes=sb[104:120]))
    if identity not in header or 'layout-oracle' not in header:
        raise ValueError('Linux reported different filesystem identity')
    root = linux(distro, directory, 'debugfs', '-R', 'stat <2>', path.name)
    if not re.search(r'User:\s*101000\s+Group:\s*202000', root):
        raise ValueError(f'Linux did not recognize both 32-bit root IDs\n{root}')
    linux(distro, directory, 'e2fsck', '-fn', path.name)
    if copies:
        group = max(copies)
        linux(distro, directory, 'e2fsck', '-fn', '-b', str(group * GROUP // BLOCK),
              '-B', str(BLOCK), path.name)
    return {'size': size, 'blocks': blocks, 'groups': groups, 'descriptor_blocks': descriptor_bytes // BLOCK,
            'physical_sector': sector, 'metadata_csum': metadata_csum, 'uuid': identity,
            'verified_backup_groups': sorted(copies)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ctl', type=Path, default=ROOT / 'build/x64/ext4ctl.exe')
    parser.add_argument('--distro', default='Ubuntu')
    parser.add_argument('--drive-size', type=int, help='Also format a sparse image of this many bytes')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Run on Windows with WSL Linux e2fsprogs installed for verification')
    cases = [(32 * MIB, 512), (GROUP, 4096), (GROUP + BLOCK, 4096),
             (GROUP + 3 * MIB, 512), (64 * GROUP + 8 * MIB, 4096)]
    if args.drive_size:
        cases.append((args.drive_size, 512))
    results = []
    for size, sector in cases:
        with tempfile.TemporaryDirectory(dir=ROOT / 'build') as temp:
            row = verify(args.ctl.resolve(), args.distro, Path(temp), size, sector)
            results.append(row)
            print(json.dumps(row), flush=True)
    if args.report:
        args.report.write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
