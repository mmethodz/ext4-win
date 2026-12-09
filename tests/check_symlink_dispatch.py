"""Verify ordinary callers can query links through the production dispatcher.

Downstream request handlers are counted adapters. GET still depends on the
normal no-follow handle checks in the separately tested FSCTL handler.
"""
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from build_open_cache_host import body

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def main():
    output = ROOT / 'build/symlink-dispatch-check'
    output.mkdir(parents=True, exist_ok=True)
    source = build.SOURCE / 'dispatch.c'
    (output / 'dispatch_request.inc').write_text(body(source.read_text(),
        r'(?m)^NTSTATUS\s*\nExt2DispatchRequest\s*\('))
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include', output]
    flags = ['/nologo', '/c', '/O2', '/Gy', '/Zl', '/GS-', '/D_AMD64_', '/DAMD64',
             '/D_WIN64', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000008',
             '/D__KERNEL__', '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1', '/wd4996']
    harness = ROOT / 'tests/symlink_dispatch_host.c'
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{path}' for path in includes], harness],
                   cwd=output, check=True)
    dll_path = output / 'dispatch-checks.dll'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib',
                    '/opt:ref', f'/out:{dll_path}', '/export:TestDispatch', output / 'symlink_dispatch_host.obj',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib',
                    vc / 'lib/x64/libcmt.lib', sdk / 'Lib' / build.KIT / 'um/x64/kernel32.lib',
                    sdk / 'Lib' / build.KIT / 'um/x64/ntdll.lib'],
                   cwd=output, check=True)
    subprocess.run([compiler / 'cl.exe', *flags, '/kernel', *[f'/I{path}' for path in includes],
                    source, f'/Fo{output / "dispatch-kernel.obj"}'], cwd=output, check=True)
    dll = C.CDLL(str(dll_path))
    dll.TestDispatch.restype = C.c_uint32
    dll.TestDispatch.argtypes = [C.c_uint32,C.c_uint32,C.c_void_p]
    cases = (
        ('GET_REPARSE_POINT',0x900A8,True),
        ('SET_REPARSE_POINT',0x900A4,False),
        ('DELETE_REPARSE_POINT',0x900AC,False),
        ('LOCK_VOLUME',0x90018,False),
        ('DISMOUNT_VOLUME',0x90020,False),
        ('GET_RETRIEVAL_POINTERS',0x90073,False),
        ('IS_VOLUME_MOUNTED',0x90028,True),
        ('REQUEST_OPLOCK_LEVEL_1',0x90000,True),
        ('REQUEST_OPLOCK_LEVEL_2',0x90004,True),
        ('UNKNOWN_CONTROL',0x9FFFC,False),
    )
    records = []
    for public in (0,1):
        for name,control,allowed in cases:
            denied = public and not allowed
            metrics = (C.c_uint32*2)()
            status = dll.TestDispatch(control,public,metrics)
            if status != (0xC0000022 if denied else 0):
                raise ValueError(f'{name} public={public} returned{status:08x}')
            expected = [0,0xC0000022] if denied else [1,0x103]
            if list(metrics) != expected:
                raise ValueError(f'{name}: incorrect dispatch/completion{list(metrics)}')
            records.append(dict(name=name,public=bool(public),dispatched=not denied,
                                status=f'0x{status:08x}'))
    inputs = [source,harness,Path(__file__)]
    (output / 'report.json').write_text(json.dumps(dict(passed=True,cases=records,
        full_dispatch_kernel_compile=True,installed_driver=False,
        sha256={str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest()
                for path in inputs}),indent=2))
    print(f'{len(records)} actual-dispatch cases passed; complete dispatcher kernel compilation passed.')


if __name__ == '__main__':
    main()
