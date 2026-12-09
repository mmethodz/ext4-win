"""Compile actual path walk/resolver/decoder/search/name-builder with memory I/O."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import build
from build_open_cache_host import body

def build_host():
    out=ROOT/'build/symlink-access-check/host';out.mkdir(parents=True,exist_ok=True)
    sdk,vc=build.windows_sdk(),build.msvc();wdk=build.windows_wdk(sdk)
    km=wdk/'Include'/build.KIT/'km'
    includes=[out,build.SOURCE/'include',build.SOURCE/'include/linux',km,km/'crt',sdk/'Include'/build.KIT/'shared',vc/'include']
    create=(build.SOURCE/'create.c').read_text();memory=(build.SOURCE/'memory.c').read_text()
    fsctl=(build.SOURCE/'fsctl.c').read_text();generic=(build.SOURCE/'ext3/generic.c').read_text()
    text='#define EXT4_LOOKUP_POSIX_COMPONENTS 0x4000000\n#define EXT4_MAX_TOTAL_LINKS 40\n'
    text+='static NTSTATUS Ext4LookupFileInternal(PEXT2_IRP_CONTEXT,PEXT2_VCB,PUNICODE_STRING,PEXT2_MCB,PEXT2_MCB*,ULONG,PULONG);\n'
    for source,pattern in ((generic,r'(?m)^static BOOLEAN Ext2NeedsAcl\('),
        (generic,r'(?m)^int ext3_check_dir_entry \('),
        (memory,r'(?m)^BOOLEAN\s*\nExt2BuildName\('),
        (memory,r'(?m)^PEXT2_MCB\s*\nExt2SearchMcbWithoutLock\('),
        (memory,r'(?m)^VOID\s*\nExt2InsertMcb\s*\('),
        (create,r'(?m)^BOOLEAN\s*\nExt2IsNameValid\('),
        (fsctl,r'(?m)^NTSTATUS\s*\nExt4ReadSymlinkTarget\('),
        (create,r'(?m)^static NTSTATUS Ext4ScanUtf8Directory\('),
        (create,r'(?m)^static NTSTATUS Ext4ScanLinkComponent\('),
        (create,r'(?m)^static NTSTATUS Ext4ResolveSymlinkInternal\('),
        (create,r'(?m)^NTSTATUS Ext4ResolveSymlink\('),
        (create,r'(?m)^static NTSTATUS\s*\nExt4LookupFileInternal\s*\('),
        (create,r'(?m)^NTSTATUS\s*\nExt2LookupFile\(')):
        text+=body(source,pattern)+'\n'
    (out/'path_functions.inc').write_text(text)
    flags=['/nologo','/c','/O2','/Gy','/Zl','/GS-','/Z7','/D_AMD64_','/DAMD64','/D_WIN64',
        '/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000008','/D__KERNEL__','/DUNICODE','/D_UNICODE','/DNDEBUG','/DWINNT=1','/wd4996']
    sources=[ROOT/'tests/symlink_access_host.c',build.SOURCE/'openpolicy.c',build.SOURCE/'ext4/inode_codec.c',
        build.SOURCE/'ext4/ext4_csum.c',build.SOURCE/'ext4/super_csum.c']
    compiler=vc/'bin/Hostx64/x64'
    subprocess.run([compiler/'cl.exe',*flags,*[f'/I{x}'for x in includes],*sources],cwd=out,check=True)
    dll=out/'symlink-access-check.dll';lib=sdk/'Lib'/build.KIT/'um/x64'
    exports=('TestPathInitialize','TestPathNode','TestPathSeal','TestPathReset','TestPathLookup','TestPathIntegrity','TestPathNameBound','TestPathLongParent')
    subprocess.run([compiler/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/opt:ref',f'/out:{dll}',
        *[f'/export:{x}'for x in exports],*[out/p.with_suffix('.obj').name for p in sources],
        lib/'ntdll.lib',lib/'kernel32.lib',vc/'lib/x64/vcruntime.lib',sdk/'Lib'/build.KIT/'ucrt/x64/ucrt.lib',vc/'lib/x64/libcmt.lib'],cwd=out,check=True)
    inputs=[ROOT/'tests/symlink_access_host.c',build.SOURCE/'create.c',build.SOURCE/'memory.c',build.SOURCE/'fsctl.c',
        build.SOURCE/'ext3/generic.c',build.SOURCE/'openpolicy.c',build.SOURCE/'include/ext4lookup.h']
    (out/'source-manifest.json').write_text(json.dumps({str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()for p in inputs},indent=2))
    return dll

if __name__=='__main__':print(build_host())
