/* SPDX-License-Identifier: GPL-2.0-only
 * Memory-only host adapter. It opens no disks; production lookup/checksum code
 * operates on a caller-owned disposable partition image. */
#include "ext2fs.h"
#include "ext4indexed_dir.h"
#include "ext4volume_tx.h"
__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);
static PUCHAR disk;
static ULONGLONG diskBytes;
static ULONG diskBlock;
/* Unreferenced xattr checksum routines in the common checksum object. */
void unlock_buffer(struct buffer_head *Buffer) { UNREFERENCED_PARAMETER(Buffer); }
void __lock_buffer(struct buffer_head *Buffer) { UNREFERENCED_PARAMETER(Buffer); }
VOID Ext4InvalidateIdentityCache(VOID) { }
PVOID Ext2AllocatePool(POOL_TYPE Type, SIZE_T Bytes, ULONG Tag)
{ UNREFERENCED_PARAMETER(Type); UNREFERENCED_PARAMETER(Tag); return HeapAlloc(GetProcessHeap(), 8, Bytes); }
VOID Ext2FreePool(PVOID P, ULONG Tag)
{ UNREFERENCED_PARAMETER(Tag); HeapFree(GetProcessHeap(), 0, P); }
BOOLEAN Ext4VolumeDataBlock(EXT4_VOLUME_TX *Tx, ULONGLONG Home)
{ UNREFERENCED_PARAMETER(Tx); return Home && Home < diskBytes / diskBlock; }
NTSTATUS Ext4RawVolumeRead(PEXT2_VCB Vcb, ULONGLONG Home, PUCHAR Image)
{ if (Home >= diskBytes / diskBlock) return STATUS_END_OF_FILE;
  RtlCopyMemory(Image, disk + Home * diskBlock, Vcb->BlockSize); return STATUS_SUCCESS; }
static struct ext4_inode *RawInode(PEXT2_VCB Vcb, ULONG Number)
{
    ULONG group = (Number - 1) / Vcb->SuperBlock->s_inodes_per_group;
    ULONG bit = (Number - 1) % Vcb->SuperBlock->s_inodes_per_group;
    ULONGLONG descriptor = (Vcb->SuperBlock->s_first_data_block + 1ULL) * diskBlock +
        (ULONGLONG)group * Vcb->sbi.s_desc_size;
    struct ext4_group_desc *gd;
    ULONGLONG table, address;
    if (!Number || Number > Vcb->SuperBlock->s_inodes_count || descriptor + Vcb->sbi.s_desc_size > diskBytes) return NULL;
    gd = (struct ext4_group_desc *)(disk + descriptor);
    table = gd->bg_inode_table_lo;
    if (Vcb->sbi.s_desc_size >= 64) table |= (ULONGLONG)gd->bg_inode_table_hi << 32;
    address = table * diskBlock + (ULONGLONG)bit * Vcb->SuperBlock->s_inode_size;
    return address + Vcb->SuperBlock->s_inode_size <= diskBytes ? (struct ext4_inode *)(disk + address) : NULL;
}
/* Apply=1 removes one of two hardlinks, enabling stock fsck to validate the
 * exact production leaf selection/checksum update independently of allocation.
 * The native VM test exercises single-link freeing and journal commit. */
NTSTATUS TestIndexed(PUCHAR Image, ULONGLONG Size, ULONG Dir, ULONG Victim,
    const UCHAR *Name, ULONG Bytes, BOOLEAN Apply, ULONGLONG *Home, PULONG Position)
{
    PEXT2_VCB vcb = Ext2AllocatePool(NonPagedPool, sizeof(*vcb), 0);
    struct inode node = {0}, victim = {0};
    struct ext4_inode *raw, *victimRaw;
    struct ext4_inode_info unused = {0};
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    if (!vcb) return STATUS_INSUFFICIENT_RESOURCES;
    disk = Image; diskBytes = Size;
    if (Size < 2048) goto done;
    vcb->SuperBlock = (PEXT2_SUPER_BLOCK)(Image + 1024);
    if (vcb->SuperBlock->s_magic != EXT2_SUPER_MAGIC || vcb->SuperBlock->s_log_block_size > 2) goto done;
    diskBlock = vcb->BlockSize = 1024u << vcb->SuperBlock->s_log_block_size;
    vcb->sb.s_fs_info = &vcb->sbi;
    vcb->sb.s_blocksize = diskBlock; vcb->sb.s_blocksize_bits = 10 + vcb->SuperBlock->s_log_block_size;
    vcb->sbi.s_es = vcb->SuperBlock;
    vcb->sbi.s_inode_size = vcb->SuperBlock->s_inode_size;
    vcb->sbi.s_desc_size = vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT ? vcb->SuperBlock->s_desc_size : 32;
    vcb->sbi.s_csum_seed = vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED ?
        vcb->SuperBlock->s_checksum_seed : crc32c(~0u, vcb->SuperBlock->s_uuid, 16);
    raw = RawInode(vcb, Dir); victimRaw = RawInode(vcb, Victim);
    if (!raw || !victimRaw) goto done;
    node.i_ino = Dir; node.i_sb = &vcb->sb; Ext2DecodeInode(&node, raw);
    victim.i_ino = Victim; victim.i_sb = &vcb->sb; Ext2DecodeInode(&victim, victimRaw);
    if (!ext4_inode_csum_verify(&node, raw, &unused) || !ext4_inode_csum_verify(&victim, victimRaw, &unused)) goto done;
    status = Ext4FindIndexedEntry(vcb, &node, Name, Bytes, Victim, Home, Position);
    if (NT_SUCCESS(status) && Apply) {
        if (victim.i_nlink != 2) { status = STATUS_NOT_SUPPORTED; goto done; }
        ((struct ext4_dir_entry_2 *)(Image + *Home * diskBlock + *Position))->inode = 0;
        ext4_dirent_csum_set(&node, (struct ext4_dir_entry *)(Image + *Home * diskBlock));
        --victim.i_nlink;
        if (!Ext2EncodeInode(victimRaw, &victim)) status = STATUS_DATA_ERROR;
    }
done:
    Ext2FreePool(vcb, 0); return status;
}
