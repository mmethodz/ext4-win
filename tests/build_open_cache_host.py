"""Compile actual cache/access/loader code into an isolated host-test DLL."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def body(source, expression):
    match = re.search(expression, source)
    if not match:
        raise ValueError(f'Production function is missing: {expression}')
    opening = source.index('{', match.start())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[match.start():end] + '\n'


def build_host(output=None):
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    out = Path(output).resolve() if output else ROOT / 'build/open-cache-tests'
    out.mkdir(parents=True, exist_ok=True)
    source = (build.SOURCE / 'ext3/generic.c').read_text()
    (out / 'needs_acl.inc').write_text(body(source, r'(?m)^static BOOLEAN Ext2NeedsAcl\('))
    (out / 'inode_loader.inc').write_text(body(source, r'(?m)^BOOLEAN\s*\nExt2LoadInode\s*\('))
    (out / 'load_buffer.inc').write_text(body(source, r'(?m)^BOOLEAN\s*\nExt2LoadBuffer\s*\('))
    release_debug = (build.SOURCE / 'debug.c').read_text().split('#else  // EXT2_DEBUG', 1)[1]
    (out / 'pool_allocator.inc').write_text(body(release_debug, r'(?m)^PVOID\s*\nExt2AllocatePool\s*\('))
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    inc = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
           sdk / 'Include' / build.KIT / 'shared', vc / 'include', out]
    flags = ['/nologo', '/c', '/O2', '/Gy', '/Zl', '/GS-', '/Z7', '/D_AMD64_', '/DAMD64',
             '/D_WIN64', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__',
             '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1', '/wd4996']
    sources = [ROOT / 'tests/open_cache_host.c', build.SOURCE / 'openpolicy.c',
               build.SOURCE / 'ext4/inode_codec.c', build.SOURCE / 'ext4/super_csum.c']
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{path}' for path in inc], *sources], cwd=out, check=True)
    exports = ['TestCacheCounts', 'TestResetCacheCounts', 'TestToken', 'TestSubject', 'TestMapToken',
               'TestCacheInitialize', 'TestRealSubject', 'TestRunSubjects', 'TestRunRealSubjects',
               'TestFailNextSave', 'Ext2DestroyUserMap',
               'Ext4IdentityGeneration', 'Ext4InvalidateIdentityCache', 'Ext4LookupIdentityCache',
               'TestInodeInitialize', 'TestInodeRaw', 'TestInodeImport', 'TestInodeRead', 'TestInodeAction', 'TestInodeFlags',
               'TestInodeEpoch', 'TestInodeStore', 'TestInodeStats', 'TestInodeCached', 'TestRunInodes',
               'TestLoadBufferFailure', 'TestPoolAllocation', 'TestPoolLastFlags', 'TestMode']
    lib = sdk / 'Lib' / build.KIT / 'um/x64'
    dll = out / 'open-cache-checks.dll'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{dll}', *[f'/export:{name}' for name in exports],
                    *[out / path.with_suffix('.obj').name for path in sources],
                    lib / 'ntdll.lib', lib / 'kernel32.lib', lib / 'advapi32.lib',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib',
                    vc / 'lib/x64/libcmt.lib'], check=True, cwd=out)
    inputs = [ROOT / 'tests/open_cache_host.c', ROOT / 'tests/driver_host.c',
              ROOT / 'tests/access_role_baseline.inc', ROOT / 'tests/access_role_baseline.json',
              ROOT / 'tests/check_open_caches.py', ROOT / 'tests/build_open_cache_host.py',
              build.SOURCE / 'include/ext4identity_cache.h', build.SOURCE / 'include/ext4inode_cache.h',
              build.SOURCE / 'access.c',
              build.SOURCE / 'usermap.c', build.SOURCE / 'inode_cache.c',
              build.SOURCE / 'ext3/generic.c', build.SOURCE / 'debug.c', *sources[1:]]
    (out / 'source-manifest.json').write_text(json.dumps({
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}, indent=2))
    return dll


if __name__ == '__main__':
    print(build_host())
