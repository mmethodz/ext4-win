"""Compile the production symlink decoder and reparse query with host I/O."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from build_open_cache_host import body

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def build_host():
    out = ROOT / 'build/symlink-reparse-check'
    out.mkdir(parents=True, exist_ok=True)
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    source = (build.SOURCE / 'fsctl.c').read_text()
    for name in ('Ext4ReadSymlinkTarget', 'Ext2GetReparsePoint'):
        (out / (name + '.inc')).write_text(body(source, r'(?m)^NTSTATUS\s*\n' + name + r'\s*\('))
    (out / 'reparse_handle.inc').write_text(body(source, r'(?m)^static BOOLEAN Ext4ReparseFileHandle\('))
    (out / 'reparse_volume.inc').write_text(body(source, r'(?m)^static NTSTATUS Ext4ReparseVolumeName\('))
    (out / 'reparse_mutation_gate.inc').write_text(body(source,
        r'(?m)^    if \(FsControlCode == FSCTL_SET_REPARSE_POINT'))
    (out / 'Ext4DecodeUtf8.inc').write_text(body((build.SOURCE / 'openpolicy.c').read_text(),
                                               r'(?m)^NTSTATUS Ext4DecodeUtf8\('))
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include', out]
    flags = ['/nologo', '/c', '/O2', '/Gy', '/Zl', '/GS-', '/D_AMD64_', '/DAMD64',
             '/D_WIN64', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000008',
             '/D__KERNEL__', '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1', '/wd4996']
    sources = [ROOT / 'tests/symlink_host.c']
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{path}' for path in includes], *sources], cwd=out, check=True)
    dll = out / 'symlink-checks.dll'
    libraries = sdk / 'Lib' / build.KIT / 'um/x64'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{dll}', '/export:TestDecode', '/export:TestReparse', '/export:TestMutationHandle',
                    '/export:TestVolumeFallback',
                    *[out / path.with_suffix('.obj').name for path in sources],
                    libraries / 'ntdll.lib', libraries / 'kernel32.lib',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib',
                    vc / 'lib/x64/libcmt.lib'], check=True, cwd=out)
    # Compile the complete changed filesystem-control translation unit as kernel code.
    subprocess.run([compiler / 'cl.exe', *flags, '/kernel', *[f'/I{path}' for path in includes],
                    build.SOURCE / 'fsctl.c', f'/Fo{out / "fsctl-kernel.obj"}'], cwd=out, check=True)
    inputs = [ROOT / 'tests/symlink_host.c', ROOT / 'tests/build_symlink_host.py',
              build.SOURCE / 'fsctl.c', build.SOURCE / 'include/ext4lookup.h',
              build.SOURCE / 'openpolicy.c']
    (out / 'source-manifest.json').write_text(json.dumps({
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}, indent=2))
    return dll


if __name__ == '__main__':
    print(build_host())
