"""Mounted and stock-Linux checks for the separately bound 512n replay lab."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile

DATA = b'Independent stock Linux journal recovery fixture.\n' * 61
APPEND = b'Windows mapped UID1000 append after Linux replay\n'
CREATED = b'Created by mapped Windows UID1000\n'


def verify_boot(root,manifest):
    if manifest is None:
        return {}
    expected = json.loads(manifest.read_text())
    if set(expected) != {'boot/vmlinuz-linux','boot/initramfs-linux'}:
        raise ValueError('Expected the two explicitly seeded boot files')
    for name,digest in expected.items():
        if hashlib.sha256((root/name).read_bytes()).hexdigest() != digest:
            raise ValueError('Windows recovery/write changed a seeded boot payload')
    return expected


def verify(root, written, created=False):
    value = (root / 'linux-committed').read_bytes()
    if value != DATA + (APPEND if written else b''):
        raise ValueError('Recovered committed Linux bytes or Windows append differ')
    if os.name != 'nt':
        node = (root / 'linux-committed').stat()
        if (node.st_uid, node.st_gid, stat.S_IMODE(node.st_mode), node.st_nlink) != (1000, 1000, 0o640, 1):
            raise ValueError('Recovery/append changed Linux inode identity or mode')
    if created and written:
        path = root / 'mapped-home/windows-created.txt'
        if path.read_bytes() != CREATED:
            raise ValueError('Mapped non-elevated create has different bytes')
        if os.name != 'nt':
            node = path.stat()
            if (node.st_uid,node.st_gid,stat.S_IMODE(node.st_mode),node.st_nlink) != (1000,1000,0o644,1):
                raise ValueError('Mapped create changed intended Linux owner/group/mode')
    return hashlib.sha256(value).hexdigest()


def token_proof():
    kernel, security = C.WinDLL('kernel32',use_last_error=True), C.WinDLL('advapi32',use_last_error=True)
    ptr, u32 = C.c_void_p, C.c_uint32
    kernel.GetCurrentProcess.restype = ptr
    kernel.CloseHandle.argtypes = [ptr]
    security.OpenProcessToken.argtypes = [ptr,u32,C.POINTER(ptr)]
    security.GetTokenInformation.argtypes = [ptr,u32,ptr,u32,C.POINTER(u32)]
    token = ptr()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(),8,C.byref(token)):
        raise C.WinError(C.get_last_error())
    values = {}
    try:
        for name,kind in (('elevation_type',18),('elevated',20)):
            value, used = u32(), u32()
            if not security.GetTokenInformation(token,kind,C.byref(value),4,C.byref(used)):
                raise C.WinError(C.get_last_error())
            values[name] = value.value
    finally:
        kernel.CloseHandle(token)
    values['administrators_enabled'] = bool(C.WinDLL('shell32').IsUserAnAdmin())
    if values['elevated'] or values['administrators_enabled']:
        raise ValueError('Mapped/unmapped workload must use an actual non-elevated token')
    return values


def denied(root):
    token = token_proof()
    kernel = C.WinDLL('kernel32',use_last_error=True)
    kernel.CreateFileW.argtypes = [C.c_wchar_p,C.c_uint32,C.c_uint32,C.c_void_p,C.c_uint32,C.c_uint32,C.c_void_p]
    kernel.CreateFileW.restype = C.c_void_p
    kernel.CloseHandle.argtypes = [C.c_void_p]
    errors = []
    for access in (0x80000000,0x40000000):
        handle = kernel.CreateFileW(str(root/'linux-committed'),access,7,None,3,0,None)
        if handle != C.c_void_p(-1).value:
            kernel.CloseHandle(handle)
            raise ValueError('Unmapped caller bypassed Linux0640 permissions')
        error = C.get_last_error()
        if error != 5:
            raise C.WinError(error)
        errors.append(error)
    print(json.dumps(dict(result='passed',phase='deny',role='unmapped',token=token,win32_errors=errors)),flush=True)


def mounted(root, write, created=False,boot_manifest=None):
    token = token_proof()
    verify(root, not write, created)
    if write:
        with (root / 'linux-committed').open('ab') as stream:
            stream.write(APPEND)
            stream.flush()
            os.fsync(stream.fileno())
        if created:
            with (root/'mapped-home/windows-created.txt').open('xb') as stream:
                stream.write(CREATED)
                stream.flush()
                os.fsync(stream.fileno())
    digest = verify(root, True, created)
    boot_hashes = verify_boot(root,boot_manifest)
    print(json.dumps(dict(result='passed', phase='write' if write else 'cold-read',
                          committed_bytes=len(DATA), windows_append_bytes=len(APPEND),sha256=digest,
                          role='mapped',uid=1000,gid=1000,created=created,token=token,
                          boot_hashes=boot_hashes)),flush=True)


def linux(vhd, created=False,boot_manifest=None):
    if os.name == 'nt' or vhd.stat().st_size != 69632512:
        raise ValueError('Stock Linux oracle needs a generated fixed fixture VHD')
    folder = vhd.resolve().parent
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        image, root = Path(temp) / 'oracle.raw', Path(temp) / 'mnt'
        with vhd.open('rb') as source, image.open('xb') as target:
            source.seek(1048576)
            for _ in range(64):
                block = source.read(1048576)
                if len(block) != 1048576:
                    raise ValueError('Incomplete generated partition')
                target.write(block)
        primary = image.read_bytes()[1024:2048]
        if struct.unpack_from('<I', primary, 96)[0] & 4:
            raise ValueError('Windows failed to retire the recovered journal cleanly')
        def checked(*args):
            result = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=60)
            print('$ ' + ' '.join(map(str, args)), flush=True)
            print(result.stdout + result.stderr, flush=True)
            if result.returncode or 'Fix?' in result.stdout + result.stderr or 'WARNING' in result.stdout + result.stderr:
                raise ValueError('Stock Linux oracle command failed')
        checked('e2fsck', '-fn', image)
        root.mkdir()
        checked('mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, root)
        try:
            digest = verify(root, True, created)
            boot_hashes = verify_boot(root,boot_manifest)
            with (root / 'linux-after-windows-replay').open('xb') as stream:
                stream.write(b'Stock Linux wrote after live Windows kernel replay.\n')
                stream.flush()
                os.fsync(stream.fileno())
            fd = os.open(root, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            checked('umount', root)
        checked('e2fsck', '-fn', image)
        (folder / 'linux-replay-result.json').write_text(json.dumps(dict(
            result='passed', strict_fsck_before=True, strict_fsck_after=True,
            linux_read_write_unmount=True, recovered_uid=1000, recovered_gid=1000,
            recovered_mode='0640', file_sha256=digest,boot_hashes=boot_hashes,
            mapped_create_uid=1000 if created else None,mapped_create_mode='0644' if created else None),indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('write','verify','deny','linux'))
    parser.add_argument('path', type=Path)
    parser.add_argument('--create',action='store_true')
    parser.add_argument('--boot-manifest',type=Path)
    args = parser.parse_args()
    if args.step == 'linux':
        linux(args.path,args.create,args.boot_manifest)
    elif args.step == 'deny':
        denied(args.path)
    else:
        mounted(args.path,args.step == 'write',args.create,args.boot_manifest)
