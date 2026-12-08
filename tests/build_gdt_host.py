"""Compile production legacy-checksum and allocator paths into an isolated DLL."""
from pathlib import Path
import re
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import build
from build_lookup_host import function


def build_host(output=None):
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    out = Path(output) if output else ROOT/'build/gdt-check/host'
    out.mkdir(parents=True, exist_ok=True)
    compiler = vc/'bin/Hostx64/x64'
    km = wdk/'Include'/build.KIT/'km'
    includes = [out, build.SOURCE/'include', build.SOURCE/'include/linux', km, km/'crt',
        sdk/'Include'/build.KIT/'shared', vc/'include']
    flags = ['/nologo','/c','/O2','/Gy','/Zl','/GS-','/Z7','/D_AMD64_', '/DAMD64',
        '/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000008',
        '/D__KERNEL__','/DUNICODE','/D_UNICODE','/DNDEBUG','/DWINNT=1','/wd4996']
    adapter = (ROOT/'tests/indexed_create_host.c').read_text()
    assert int(re.search(r'\bmetrics\[(\d+)\]',adapter)[1]) <= 16
    # This upstream test adapter is shared. Check its ABI rather than silently
    # depending on an older operation/metrics layout while it evolves.
    assert 'UCHAR Mode, PULONG Counts)' in adapter
    adapter = adapter.replace('UCHAR Mode, PULONG Counts)', 'ULONG Mode, PULONG Counts)')
    assert '    status = Mode == 1 ? Ext4CreateDirectoryTx' in adapter
    probe = function(adapter, '    if (Mode == 2) {')
    adapter = adapter.replace(probe, '')
    adapter = adapter.replace('static PUCHAR disk, cache;', 'static BOOLEAN gdtCutHome;\nstatic PUCHAR disk, cache;')
    adapter = adapter.replace('    ULONGLONG home = Block;',
        '    ULONGLONG home = Block;\n    if (gdtCutHome && !Journal) return STATUS_IO_DEVICE_ERROR;')
    adapter = adapter.replace('    cache = journalSuper = transactionScratch = NULL;',
        '    gdtCutHome = Mode == 3;\n    cache = journalSuper = transactionScratch = NULL;')
    for signature in ('NTSTATUS Ext4AllocateRun(',):
        adapter = adapter.replace(function(adapter, signature), '')
    adapter = adapter.replace('    vcb->sbi.s_groups_count =',
        '    vcb->sbi.s_desc_per_block = bs / vcb->sbi.s_desc_size;\n'
        '    vcb->sbi.s_blocks_per_group = vcb->SuperBlock->s_blocks_per_group;\n'
        '    vcb->sbi.s_clusters_per_group = vcb->SuperBlock->s_clusters_per_group;\n'
        '    vcb->sbi.s_inodes_per_group = vcb->SuperBlock->s_inodes_per_group;\n    vcb->sbi.s_groups_count =')
    adapter = adapter.replace('    status = Mode == 1 ? Ext4CreateDirectoryTx',
        '    status = Mode == 2 ? TestFreeFile(vcb, &node) : Mode == 1 ? Ext4CreateDirectoryTx')
    wrapper = (ROOT/'tests/gdt_host.inc').read_text()
    adapter = adapter.replace('NTSTATUS TestIndexedCreate(', wrapper+'\nNTSTATUS TestIndexedCreate(')
    identity = function(adapter, 'NTSTATUS TestIndexedCreate(')
    assert identity.count('&name, 1000, 1000)') == 2
    identity = identity.replace('NTSTATUS TestIndexedCreate(', 'NTSTATUS TestCreateWithIds(', 1)
    identity = identity.replace('ULONG Mode, PULONG Counts)', 'ULONG Mode, ULONG Uid, ULONG Gid, PULONG Counts)', 1)
    identity = identity.replace('&name, 1000, 1000)', '&name, Uid, Gid)')
    adapter += '\n'+identity+'\n'
    # Keep production source inclusion relative to the generated adapter.
    adapter = adapter.replace('"../Ext4Fsd/', '"../../../Ext4Fsd/')
    adapter_path = out/'gdt_adapter.c'; adapter_path.write_text(adapter)
    generic = (build.SOURCE/'ext3/generic.c').read_text()
    (out/'needs_acl.inc').write_text(function(generic, 'static BOOLEAN Ext2NeedsAcl('))
    helpers = [function(generic, result+' '+name+'(') for result,name in (
        ('ext4_fsblk_t','ext4_inode_bitmap'), ('ext4_fsblk_t','ext4_inode_table'),
        ('ext4_fsblk_t','ext4_block_bitmap'), ('__u32','ext4_free_blks_count'),
        ('__u32','ext4_free_inodes_count'), ('__u32','ext4_used_dirs_count'),
        ('__u32','ext4_itable_unused_count'), ('void','ext4_free_blks_set'),
        ('void','ext4_free_inodes_set'), ('void','ext4_used_dirs_set'), ('void','ext4_itable_unused_set'),
        ('int','ext4_check_descriptors'))]
    mount = (build.SOURCE/'mountcheck.c').read_text()
    helpers += [function(mount, signature) for signature in
        ('static BOOLEAN Ext4WritableFormat(', 'NTSTATUS Ext4SetRecoveryFlag(', 'NTSTATUS\nExt2CheckMount(')]
    helpers_path = out/'gdt_functions.c'
    helpers_path.write_text('#include "ext2fs.h"\n#include "ext4orphancheck.h"\n'+'\n'.join(helpers))
    hashes = (build.SOURCE/'ext3/htree.c').read_text()
    prefix = hashes[:hashes.index('#endif /* EXT2_HTREE_INDEX */')+len('#endif /* EXT2_HTREE_INDEX */')]
    hashes_path = out/'gdt_hash.c'; hashes_path.write_text(prefix+'\n'+function(hashes, 'int ext3_dirhash('))
    growth = (build.SOURCE/'ext4/growth_tx.c').read_text()
    allocator_path = out/'gdt_allocator.c'
    allocator_path.write_text(growth[:growth.index('typedef struct _EXT4_LEAF_RUN')])
    sources = [adapter_path, helpers_path, hashes_path, build.SOURCE/'ext3/indexed_dir_tx.c',
        allocator_path, build.SOURCE/'ext4/ext4_csum.c',
        build.SOURCE/'ext4/super_csum.c', build.SOURCE/'ext4/inode_codec.c', build.SOURCE/'openpolicy.c']
    subprocess.run([compiler/'cl.exe', *flags, *[f'/I{p}' for p in includes], *sources], cwd=out, check=True)
    kernel = out/'kernel'; kernel.mkdir(exist_ok=True)
    subprocess.run([compiler/'cl.exe', *[f for f in flags if f != '/GS-'], '/kernel','/GS','/guard:cf',
        *[f'/I{p}' for p in includes], build.SOURCE/'mountcheck.c', build.SOURCE/'ext3/generic.c',
        build.SOURCE/'ext3/namespace_tx.c'], cwd=kernel, check=True)
    dll = out/'gdt-check.dll'; lib = sdk/'Lib'/build.KIT/'um/x64'
    subprocess.run([compiler/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/opt:ref',f'/out:{dll}',
        '/export:TestIndexedCreate','/export:TestCreateWithIds','/export:TestGdtChecksum','/export:TestGdtDescriptors','/export:Ext2CheckMount',
        *[out/p.with_suffix('.obj').name for p in sources], lib/'ntdll.lib',lib/'kernel32.lib',
        vc/'lib/x64/vcruntime.lib',sdk/'Lib'/build.KIT/'ucrt/x64/ucrt.lib',vc/'lib/x64/libcmt.lib'], cwd=out, check=True)
    return dll


if __name__ == '__main__': print(build_host())
