"""Build isolated production lookup/hash/validation code with a memory adapter."""
from pathlib import Path
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import build

def function(source, prefix):
    start = source.index(prefix)
    opening = source.index('{', start)
    depth, end = 1, opening+1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]

def build_host():
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    out = ROOT/'build/lookup-check'; out.mkdir(parents=True, exist_ok=True)
    compiler = vc/'bin/Hostx64/x64'
    km = wdk/'Include'/build.KIT/'km'
    includes = [build.SOURCE/'include', build.SOURCE/'include/linux', km, km/'crt',
        sdk/'Include'/build.KIT/'shared', vc/'include']
    flags = ['/nologo','/c','/O2','/Gy','/Zl','/GS-','/Z7','/D_AMD64_', '/DAMD64',
        '/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000008',
        '/D__KERNEL__','/DUNICODE','/D_UNICODE','/DNDEBUG','/DWINNT=1','/wd4996']
    header = '#include "ext2fs.h"\n#include "ext4open.h"\n#include "ext4lookup.h"\n'
    scan = function((build.SOURCE/'create.c').read_text(), 'static NTSTATUS Ext4ScanUtf8Directory(')
    body = function((build.SOURCE/'ext3/namespace_tx.c').read_text(), 'NTSTATUS Ext4ValidateDirectoryBlock(')
    body += '\n'+function((build.SOURCE/'ext3/generic.c').read_text(), 'int ext3_check_dir_entry (')
    policy = (build.SOURCE/'openpolicy.c').read_text()
    body += '\n'+function(policy, 'int Ext4Utf8NamesEqual(')
    body += '\n'+function(policy, 'NTSTATUS Ext4DecodeUtf8(')
    body += '\n#define Ext4LookupIndexedExact(...) STATUS_NOT_FOUND\n'
    body += scan.replace('static NTSTATUS Ext4ScanUtf8Directory(', 'NTSTATUS LookupBaseline(', 1)
    body += '\n#undef Ext4LookupIndexedExact\n'
    body += scan.replace('static NTSTATUS Ext4ScanUtf8Directory(', 'NTSTATUS LookupOptimized(', 1)
    selected = out/'lookup_functions.c'; selected.write_text(header+body)
    hashes = (build.SOURCE/'ext3/htree.c').read_text()
    prefix = hashes[:hashes.index('#endif /* EXT2_HTREE_INDEX */')+len('#endif /* EXT2_HTREE_INDEX */')]
    hashes_source = out/'lookup_hash.c'
    hashes_source.write_text(prefix+'\n'+function(hashes, 'int ext3_dirhash('))
    sources = [ROOT/'tests/lookup_host.c', build.SOURCE/'ext3/lookup.c', selected, hashes_source,
        build.SOURCE/'ext4/ext4_csum.c', build.SOURCE/'ext4/super_csum.c', build.SOURCE/'ext4/inode_codec.c']
    subprocess.run([compiler/'cl.exe', *flags, *[f'/I{p}' for p in includes], *sources], cwd=out, check=True)
    kernel = out/'kernel'; kernel.mkdir(exist_ok=True)
    subprocess.run([compiler/'cl.exe', *[f for f in flags if f != '/GS-'], '/kernel','/GS','/guard:cf',
        *[f'/I{p}' for p in includes], build.SOURCE/'ext3/lookup.c', build.SOURCE/'create.c'], cwd=kernel, check=True)
    dll = out/'lookup-check.dll'
    exports = ('TestLookup','TestLookupHash','TestLookupChecksum')
    lib = sdk/'Lib'/build.KIT/'um/x64'
    subprocess.run([compiler/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/opt:ref',f'/out:{dll}',
        *[f'/export:{name}' for name in exports], *[out/p.with_suffix('.obj').name for p in sources],
        lib/'ntdll.lib',lib/'kernel32.lib',vc/'lib/x64/vcruntime.lib',
        sdk/'Lib'/build.KIT/'ucrt/x64/ucrt.lib',vc/'lib/x64/libcmt.lib'], cwd=out, check=True)
    return dll

if __name__ == '__main__': print(build_host())
