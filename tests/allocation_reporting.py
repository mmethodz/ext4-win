"""Compare native allocation reporting with real ext4 sparse/preallocation inodes."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def prepare(directory):
    directory = directory.resolve()
    if ROOT / 'build' not in directory.parents or directory.exists():
        raise ValueError('Choose a fresh run directory below build')
    directory.mkdir(parents=True)
    image, mount = directory / 'image.raw', directory / 'mnt'
    logs, mounted = [], False

    def run(command):
        result = subprocess.run([str(x) for x in command], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        logs.append(' '.join(map(str, command)) + '\n' + result.stdout)
        if result.returncode or 'Fix?' in result.stdout or 'WARNING' in result.stdout:
            raise ValueError(result.stdout)
        return result.stdout

    try:
        with image.open('xb') as stream:
            stream.truncate(32 * 1024**2)
        run(['mke2fs', '-q', '-F', '-t', 'ext4', '-b', '4096', '-I', '256', '-O',
             '64bit,extent,metadata_csum,^orphan_file', image])
        mount.mkdir()
        run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, mount])
        mounted = True
        for name in ('all-hole', 'partial'):
            with (mount / name).open('xb') as stream:
                stream.truncate(8 * 1024**2)
                if name == 'partial':
                    stream.seek(4 * 1024**2)
                    stream.write(b'p' * 4096)
                stream.flush()
                os.fsync(stream.fileno())
        (mount / 'preallocated').touch()
        run(['fallocate', '--keep-size', '-l', str(8 * 1024**2), mount / 'preallocated'])
        with (mount / 'dense').open('xb') as stream:
            stream.write(b'abc')
            stream.flush()
            os.fsync(stream.fileno())
        (mount / 'hardlink').hardlink_to(mount / 'dense')
        run(['sync', '-f', mount])
        rows = []
        for name in ('all-hole', 'partial', 'preallocated', 'dense', 'hardlink'):
            info = (mount / name).stat()
            rows.append(dict(name=name, eof=info.st_size, allocated=info.st_blocks * 512,
                             ino=info.st_ino, links=info.st_nlink))
        run(['umount', mount])
        mounted = False
        run(['e2fsck', '-fn', image])
        with image.open('rb') as stream:
            stream.seek(1024)
            superblock = stream.read(1024)
            inode_bytes, = struct.unpack_from('<H', superblock, 88)
            for row in rows:
                listing = run(['debugfs', '-R', f'imap /{row["name"]}', image])
                match = re.search(r'located at block (\d+), offset (0x[0-9a-fA-F]+)', listing)
                if not match:
                    raise ValueError('Missing real inode mapping')
                stream.seek(int(match[1]) * 4096 + int(match[2], 16))
                row['raw'] = stream.read(inode_bytes).hex()
        (directory / 'inodes.json').write_text(json.dumps(dict(superblock=superblock.hex(), cases=rows), indent=2))
        print('Real Linux sparse/preallocated/dense/hardlink metadata captured; strict fsck passed.')
    finally:
        if mounted:
            subprocess.run(['umount', str(mount)], check=True)
        image.unlink(missing_ok=True)
        if mount.exists():
            mount.rmdir()
        (directory / 'linux.log').write_text('\n'.join(logs))


def check(directory):
    sys.path.insert(0, str(ROOT / 'tools'))
    import build
    vc, sdk = build.msvc(), build.windows_sdk()
    wdk = build.windows_wdk(sdk)
    output = ROOT / 'build/metadata-check/allocation'
    output.mkdir(parents=True, exist_ok=True)
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include']
    flags = ['/nologo', '/c', '/O2', '/Gy', '/Zl', '/GS-', '/W3', '/wd4996', '/wd4995',
             '/D_AMD64_', '/DAMD64', '/D_WIN64', '/D_WIN32_WINNT=0x0A00',
             '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__', '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1']
    compiler = vc / 'bin/Hostx64/x64'
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes],
                    ROOT / 'tests/allocation_host.c', build.SOURCE / 'ext4/inode_codec.c',
                    build.SOURCE / 'ext4/super_csum.c'], cwd=output, check=True)
    dll_path = output / 'allocation.dll'
    um = sdk / 'Lib' / build.KIT / 'um/x64'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{dll_path}', '/export:TestRawAllocation', '/export:TestStreamAllocation',
                    output / 'allocation_host.obj', output / 'inode_codec.obj', output / 'super_csum.obj', um / 'ntdll.lib',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib', vc / 'lib/x64/libcmt.lib'], check=True)
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes],
                    build.SOURCE / 'dirctl.c', build.SOURCE / 'fileinfo.c', build.SOURCE / 'fastio.c'], cwd=output, check=True)
    dll = C.WinDLL(str(dll_path))
    dll.TestRawAllocation.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(C.c_int64)]
    dll.TestStreamAllocation.argtypes = [C.c_uint64, C.c_int64, C.c_ubyte, C.POINTER(C.c_int64), C.POINTER(C.c_int64)]
    data = json.loads((directory / 'inodes.json').read_text())
    sb = C.create_string_buffer(bytes.fromhex(data['superblock']))
    results = []
    for row in data['cases']:
        raw = C.create_string_buffer(bytes.fromhex(row['raw']))
        actual = C.c_int64(-1)
        assert dll.TestRawAllocation(sb, raw, C.byref(actual)) == 0
        assert actual.value == row['allocated'], row
        logical = (row['eof'] + 4095) & ~4095
        preserved = C.c_int64(-1)
        assert dll.TestStreamAllocation(row['allocated'] // 512, logical, 0, C.byref(actual), C.byref(preserved)) == 0
        assert actual.value == row['allocated'] and preserved.value == logical
        assert dll.TestStreamAllocation(row['allocated'] // 512, logical, 1, C.byref(actual), C.byref(preserved)) == 0
        assert actual.value == row['allocated'] and preserved.value == logical
        results.append({k: v for k, v in row.items() if k != 'raw'})
    actual, preserved = C.c_int64(-1), C.c_int64(-1)
    assert dll.TestStreamAllocation((1 << 63) // 512, 4096, 0, C.byref(actual), C.byref(preserved)) != 0
    assert preserved.value == 4096
    # Verify both huge_file encodings through the actual inode decoder.
    for huge, unit in ((False, 512), (True, 4096)):
        disk = bytearray(bytes.fromhex(data['superblock']))
        struct.pack_into('<I', disk, 100, struct.unpack_from('<I', disk, 100)[0] | 8)
        raw = bytearray(bytes.fromhex(data['cases'][3]['raw']))
        struct.pack_into('<I', raw, 28, 3)
        struct.pack_into('<H', raw, 116, 1)
        struct.pack_into('<I', raw, 32, 0x80000 | (0x40000 if huge else 0))
        assert dll.TestRawAllocation(C.create_string_buffer(bytes(disk)), C.create_string_buffer(bytes(raw)), C.byref(actual)) == 0
        assert actual.value == ((1 << 32) + 3) * unit
    report = dict(result='pass', accounting='ext4 inode-accounted space, including possible EA/metadata; per-name hardlinks are not unique totals', cases=results,
                  huge_file_units='pass', overflow='rejected', cache_logical_size='preserved', followed_symlink_allocation='target inode', image_removed=True)
    (directory / 'report.json').write_text(json.dumps(report, indent=2))
    print('Real inode allocation matches Linux for sparse, preallocated, dense, hardlink and followed-symlink cases; huge-file units, overflow and cached logical sizes passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'check'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        if os.name == 'nt' or os.geteuid() != 0:
            parser.error('Prepare runs as root in a private Linux mount namespace')
        prepare(args.directory)
    else:
        check(args.directory)
