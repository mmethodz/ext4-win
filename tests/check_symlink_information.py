"""Check real file-information formatting for followed and no-follow symlinks.

This compiles the production query. FCBs and directory-target classification
are mocked. Real symlink traversal, directory queries and guests are separate.
"""
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def main():
    output = ROOT / 'build/symlink-information-check'
    output.mkdir(parents=True, exist_ok=True)
    vc, sdk = build.msvc(), build.windows_sdk()
    wdk = build.windows_wdk(sdk)
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include']
    flags = ['/nologo', '/c', '/O2', '/Gy', '/Zl', '/GS-', '/W3', '/wd4996',
             '/D_AMD64_', '/DAMD64', '/D_WIN64', '/D_WIN32_WINNT=0x0A00',
             '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__', '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1']
    # Keep the actual query and its helper byte-for-byte, excluding unrelated
    # mutation entry points and their lower-device/kernel dependencies.
    source = (build.SOURCE / 'fileinfo.c').read_text()
    query_source = output / 'fileinfo_query.c'
    query_source.write_text(source[:source.index('\nNTSTATUS\nExt2SetFileInformation')])
    flags += [f'/DHOST_INFORMATION_SOURCE="{query_source.as_posix()}"']
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes],
                    ROOT / 'tests/symlink_information_host.c'], cwd=output, check=True)
    library = output / 'symlink-information.dll'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{library}', output / 'symlink_information_host.obj',
                    sdk / 'Lib' / build.KIT / 'um/x64/ntdll.lib',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib',
                    vc / 'lib/x64/libcmt.lib'], check=True)
    dll = C.WinDLL(str(library))
    query = dll.HostSymlinkInformation
    query.argtypes = [C.c_uint32, C.c_ubyte, C.c_ubyte, C.c_void_p, C.c_uint32,
                      C.POINTER(C.c_uint32), C.POINTER(C.c_uint32)]
    query.restype = C.c_uint32
    results = []
    for nofollow in (False, True):
        for directory in (False, True):
            for kind in (4, 5, 6, 9, 14, 18, 34, 35):
                buffer = C.create_string_buffer(1024)
                actual, calls = C.c_uint32(), C.c_uint32()
                if query(kind, nofollow, directory, buffer, len(buffer), C.byref(actual), C.byref(calls)):
                    raise ValueError(f'Native information query failed: {kind}, {nofollow}, {directory}')
                data = buffer.raw[:actual.value]
                assert calls.value == int(nofollow and kind in (4, 5, 18, 34, 35))
                attributes = (0x400 if nofollow else 0x80) | (0x10 if directory else 0)
                if directory and not nofollow: attributes = 0x10
                if kind in (4, 18):
                    assert struct.unpack_from('<q', data)[0] == (100 if nofollow else 200)
                    assert struct.unpack_from('<I', data, 32)[0] == attributes
                if kind in (5, 18):
                    offset = 40 if kind == 18 else 0
                    allocation, size, links = struct.unpack_from('<qqI', data, offset)
                    assert bool(data[offset + 21]) == directory
                    assert size == (0 if directory else 7 if nofollow else 123456)
                    assert allocation == (0 if directory else 131072 if nofollow else 8192)
                    assert links == (1 if nofollow else 3)
                if kind == 6:
                    assert struct.unpack_from('<q', data)[0] == (70 if nofollow else 900)
                if kind == 9:
                    assert struct.unpack_from('<I', data)[0] == 8
                    assert data[4:].decode('utf-16le') == '\\bin'
                if kind == 14:
                    assert struct.unpack_from('<q', data)[0] == 0
                if kind == 34:
                    assert struct.unpack_from('<I', data, 48)[0] == attributes
                if kind == 35:
                    assert struct.unpack_from('<II', data) == (attributes, 0xa000000c if nofollow else 0)
                results.append(dict(information_class=kind, nofollow=nofollow, directory_hint=directory))
    report = dict(passed=True, cases=results, source_sha256={
        path.as_posix(): hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
        for path in (Path('Ext4Fsd/fileinfo.c'), Path('Ext4Fsd/include/ext4allocation.h'))},
        restrictions=['RAM FCBs', 'directory target classification mocked', 'no loaded driver or Explorer'],
        disk_images_created=False, physical_devices_used=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('32 native information cases passed; target metadata and link identity are consistent, with no resolution for name, ID or position queries.')


if __name__ == '__main__':
    main()
