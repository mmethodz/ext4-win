"""Compile isolated production indexed lookup and unlink objects plus a host DLL."""
from pathlib import Path
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build
from build_lookup_host import function

def build_host():
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    out = ROOT / 'build/indexed-check'
    out.mkdir(parents=True, exist_ok=True)
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    inc = [build.SOURCE/'include', build.SOURCE/'include/linux', km, km/'crt',
           sdk/'Include'/build.KIT/'shared', vc/'include']
    flags = ['/nologo','/c','/O2','/Gy','/Zl','/GS-','/Z7','/D_AMD64_', '/DAMD64',
             '/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000008',
             '/D__KERNEL__','/DUNICODE','/D_UNICODE','/DNDEBUG','/DWINNT=1','/wd4996']
    # Compile these production function bodies verbatim without importing the
    # unrelated kernel namespace allocator and Cache Manager entry points.
    source = (build.SOURCE/'ext3/namespace_tx.c').read_text()
    bodies = []
    for name in ('Ext4DirectoryBlockHome', 'Ext4ValidateDirectoryBlock'):
        start = source.index('NTSTATUS ' + name + '(')
        opening = source.index('{', start)
        depth, end = 1, opening + 1
        while depth:
            depth += (source[end] == '{') - (source[end] == '}')
            end += 1
        bodies.append(source[start:end])
    subset = out/'directory_functions.c'
    subset.write_text('#include "ext2fs.h"\n' + '\n'.join(bodies))
    hashes = (build.SOURCE/'ext3/htree.c').read_text()
    prefix = hashes[:hashes.index('#endif /* EXT2_HTREE_INDEX */')+len('#endif /* EXT2_HTREE_INDEX */')]
    hashes_source = out/'indexed_hash.c'
    hashes_source.write_text(prefix+'\n'+function(hashes, 'int ext3_dirhash('))
    sources = [ROOT/'tests/indexed_host.c', build.SOURCE/'ext3/indexed_dir_tx.c',
               subset, hashes_source, build.SOURCE/'ext3/unlink_tx.c',
               build.SOURCE/'ext4/ext4_csum.c', build.SOURCE/'ext4/super_csum.c',
               build.SOURCE/'ext4/inode_codec.c', build.SOURCE/'openpolicy.c']
    subprocess.run([compiler/'cl.exe', *flags, *[f'/I{p}' for p in inc], *sources], cwd=out, check=True)
    kernel = out/'kernel'
    kernel.mkdir(exist_ok=True)
    subprocess.run([compiler/'cl.exe', *[f for f in flags if f != '/GS-'], '/kernel', '/GS',
        '/guard:cf', *[f'/I{p}' for p in inc], build.SOURCE/'ext3/indexed_dir_tx.c',
        build.SOURCE/'ext3/unlink_tx.c', build.SOURCE/'create.c', build.SOURCE/'dirctl.c'], cwd=kernel, check=True)
    dll = out/'indexed-check.dll'
    lib = sdk/'Lib'/build.KIT/'um/x64'
    subprocess.run([compiler/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/opt:ref',
        f'/out:{dll}','/export:TestIndexed', *[out/p.with_suffix('.obj').name for p in sources if p.name!='unlink_tx.c'],
        lib/'ntdll.lib',lib/'kernel32.lib',vc/'lib/x64/vcruntime.lib',
        sdk/'Lib'/build.KIT/'ucrt/x64/ucrt.lib',vc/'lib/x64/libcmt.lib'], cwd=out, check=True)
    return dll
if __name__ == '__main__': print(build_host())
