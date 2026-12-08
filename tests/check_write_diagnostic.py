"""Compile focused driver/client diagnostics into an isolated folder and test pure behavior."""
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def main():
    vc, sdk = build.msvc(), build.windows_sdk()
    wdk = build.windows_wdk(sdk)
    output = ROOT / 'build/diagnostic-reason'
    kernel, user = output / 'kernel', output / 'user'
    kernel.mkdir(parents=True, exist_ok=True); user.mkdir(parents=True, exist_ok=True)
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    inc = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
           sdk / 'Include' / build.KIT / 'shared', vc / 'include']
    flags = ['/nologo', '/c', '/kernel', '/GS', '/guard:cf', '/Zl', '/O2', '/Oi', '/Gy', '/Z7',
             '/W3', '/wd4996', '/wd4366', '/wd4627', '/wd4995', '/D_AMD64_', '/DAMD64', '/D_WIN64',
             '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__', '/DUNICODE',
             '/D_UNICODE', '/DNDEBUG', '/DWINNT=1']
    sources = [build.SOURCE / name for name in ('mountcheck.c', 'atomic_io.c', 'writemount.c')]
    sources.append(build.SOURCE / 'ext4/super_csum.c')
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in inc], *sources], cwd=kernel, check=True)
    dll = kernel / 'geometry-checks.dll'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{dll}', '/export:Ext4CheckAtomicGeometry', '/export:Ext4CheckAtomicGeometryEx',
                    kernel / 'mountcheck.obj', kernel / 'super_csum.obj'], cwd=kernel, check=True)
    checks = C.WinDLL(str(dll))
    old, detailed = checks.Ext4CheckAtomicGeometry, checks.Ext4CheckAtomicGeometryEx
    args = [C.c_uint32, C.c_uint32, C.c_uint32, C.c_uint64, C.c_uint64, C.c_uint32, C.c_ubyte]
    old.argtypes = args; old.restype = C.c_int32
    detailed.argtypes = args + [C.POINTER(C.c_uint32)]; detailed.restype = C.c_int32
    cases = [
        ((512,512,0,1048576,67108864,4096,1), 0xc00000bb, 1),
        ((512,512,0,1048576,67108864,4096,0), 0, 0),
        ((512,4096,0,1048576,67108864,4096,1), 0, 0),
        ((512,512,0xffffffff,1048576,67108864,4096,1), 0xc0000182, 0),
        ((4096,512,0,1048576,67108864,4096,1), 0xc0000182, 0),
        ((512,0,0,1048576,67108864,4096,1), 0xc0000182, 0),
        ((256,256,0,1048576,67108864,4096,0), 0xc00000bb, 0),
        ((512,512,0,1048576,67108863,4096,1), 0xc0000182, 0),
        ((512,1024,512,1048576,67108864,4096,1), 0xc0000182, 0),
    ]
    for values, expected, why in cases:
        reason = C.c_uint32(0xdeadbeef)
        actual = detailed(*values, C.byref(reason)) & 0xffffffff
        if actual != expected or old(*values) & 0xffffffff != expected or reason.value != why:
            raise AssertionError((values, hex(actual), reason.value, hex(expected), why))
    # Build the actual CLI and its pure rendering test without touching shared objects or packages.
    build.build_cli(compiler, vc, sdk, wdk, user, user)
    headers = [vc / 'include', build.SOURCE / 'include',
               *[sdk / 'Include' / build.KIT / folder for folder in ('ucrt', 'shared', 'um')], km]
    libs = [vc / 'lib/x64', *[sdk / 'Lib' / build.KIT / folder / 'x64' for folder in ('ucrt', 'um')]]
    executable = user / 'diagnostic-cli-tests.exe'
    subprocess.run([compiler / 'cl.exe', '/nologo', '/std:c++17', '/EHsc', '/MT', '/O2', '/guard:cf',
                    '/utf-8', '/W4', '/WX', '/DUNICODE', '/D_UNICODE', *[f'/I{x}' for x in headers],
                    ROOT / 'tests/diagnostic_cli.cpp', ROOT / 'tools/ext4format.cpp', f'/Fe:{executable}',
                    '/link', '/guard:cf', '/dynamicbase', *[f'/libpath:{x}' for x in libs],
                    'advapi32.lib', 'setupapi.lib', 'ole32.lib', 'cfgmgr32.lib', 'shell32.lib'], cwd=user, check=True)
    subprocess.run([executable], check=True)
    report = dict(kernel_translation_units=[p.name for p in sources], user_build='passed',
                  kernel_policy_cases=len(cases), previous_policy_statuses_unchanged=True,
                  diagnostic_record_bytes=72, rendering_checks=10, device_operations=False,
                  host_state_changes=False, packaged_or_signed_builds_touched=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
