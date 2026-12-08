"""Compile production indexed create/meta/JBD2 bodies into an isolated host DLL."""
from pathlib import Path
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import build
from build_lookup_host import function

def build_host():
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    out = ROOT/'build/indexed-create-check/host'; out.mkdir(parents=True, exist_ok=True)
    compiler = vc/'bin/Hostx64/x64'
    km = wdk/'Include'/build.KIT/'km'
    includes = [out, build.SOURCE/'include', build.SOURCE/'include/linux', km, km/'crt',
        sdk/'Include'/build.KIT/'shared', vc/'include']
    flags = ['/nologo','/c','/O2','/Gy','/Zl','/GS-','/Z7','/D_AMD64_', '/DAMD64',
        '/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000008',
        '/D__KERNEL__','/DUNICODE','/D_UNICODE','/DNDEBUG','/DWINNT=1','/wd4996']
    hashes = (build.SOURCE/'ext3/htree.c').read_text()
    prefix = hashes[:hashes.index('#endif /* EXT2_HTREE_INDEX */')+len('#endif /* EXT2_HTREE_INDEX */')]
    hashes_source = out/'indexed_hash.c'
    hashes_source.write_text(prefix+'\n'+function(hashes, 'int ext3_dirhash('))
    generic = (build.SOURCE/'ext3/generic.c').read_text()
    (out/'needs_acl.inc').write_text(function(generic, 'static BOOLEAN Ext2NeedsAcl('))
    helpers = [function(generic, result+' '+name+'(') for result,name in (
        ('ext4_fsblk_t','ext4_inode_bitmap'), ('ext4_fsblk_t','ext4_inode_table'),
        ('__u32','ext4_free_inodes_count'), ('__u32','ext4_used_dirs_count'),
        ('__u32','ext4_itable_unused_count'), ('void','ext4_free_inodes_set'),
        ('void','ext4_used_dirs_set'), ('void','ext4_itable_unused_set'))]
    mount = (build.SOURCE/'mountcheck.c').read_text()
    helpers += [function(mount, signature) for signature in
        ('static BOOLEAN Ext4WritableFormat(', 'NTSTATUS Ext4SetRecoveryFlag(', 'NTSTATUS\nExt2CheckMount(')]
    helper_source = out/'inode_mount_functions.c'
    helper_source.write_text('#include "ext2fs.h"\n#include "ext4orphancheck.h"\n'+'\n'.join(helpers))
    sources = [ROOT/'tests/indexed_create_host.c', build.SOURCE/'ext3/indexed_dir_tx.c', hashes_source,
        helper_source,
        build.SOURCE/'ext4/ext4_csum.c', build.SOURCE/'ext4/super_csum.c', build.SOURCE/'ext4/inode_codec.c',
        build.SOURCE/'openpolicy.c']
    subprocess.run([compiler/'cl.exe', *flags, *[f'/I{p}' for p in includes], *sources], cwd=out, check=True)
    kernel = out/'kernel'; kernel.mkdir(exist_ok=True)
    subprocess.run([compiler/'cl.exe', *[f for f in flags if f != '/GS-'], '/kernel','/GS','/guard:cf',
        *[f'/I{p}' for p in includes], build.SOURCE/'ext3/indexed_dir_tx.c',
        build.SOURCE/'ext3/namespace_tx.c'], cwd=kernel, check=True)
    dll = out/'indexed-create-check.dll'
    lib = sdk/'Lib'/build.KIT/'um/x64'
    subprocess.run([compiler/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/opt:ref',f'/out:{dll}',
        '/export:TestIndexedCreate','/export:TestIndexedHash', *[out/p.with_suffix('.obj').name for p in sources],
        lib/'ntdll.lib',lib/'kernel32.lib',vc/'lib/x64/vcruntime.lib',
        sdk/'Lib'/build.KIT/'ucrt/x64/ucrt.lib',vc/'lib/x64/libcmt.lib'], cwd=out, check=True)
    return dll

if __name__ == '__main__': print(build_host())
