/* SPDX-License-Identifier: GPL-2.0-only
 * Logical directory-block adapter. No device or image is opened. */
#include "ext2fs.h"
#include "ext4lookup.h"
__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);
NTSTATUS LookupBaseline(PEXT2_IRP_CONTEXT, PEXT2_VCB, PEXT2_MCB, struct dentry *, PULONG);
NTSTATUS LookupOptimized(PEXT2_IRP_CONTEXT, PEXT2_VCB, PEXT2_MCB, struct dentry *, PULONG);
static struct buffer_head *heads;
static ULONG blockCount, reads;
static LONG failedBlock;
PVOID Ext2AllocatePool(POOL_TYPE Type, SIZE_T Bytes, ULONG Tag)
{ UNREFERENCED_PARAMETER(Type); UNREFERENCED_PARAMETER(Tag); return HeapAlloc(GetProcessHeap(), 8, Bytes); }
VOID Ext2FreePool(PVOID P, ULONG Tag)
{ UNREFERENCED_PARAMETER(Tag); HeapFree(GetProcessHeap(), 0, P); }
void unlock_buffer(struct buffer_head *Buffer) { UNREFERENCED_PARAMETER(Buffer); }
void __lock_buffer(struct buffer_head *Buffer) { UNREFERENCED_PARAMETER(Buffer); }
void __brelse(struct buffer_head *Buffer) { if (Buffer) --Buffer->b_count.counter; }
struct buffer_head *ext3_bread(struct ext2_icb *Context, struct inode *Node, unsigned long Block, int *Error)
{
    UNREFERENCED_PARAMETER(Context); UNREFERENCED_PARAMETER(Node);
    ++reads;
    if (Block >= blockCount || Block == (ULONG)failedBlock) { *Error = -EIO; return NULL; }
    ++heads[Block].b_count.counter;
    return &heads[Block];
}
static void Setup(PEXT2_VCB Vcb, PEXT2_MCB Parent, PEXT2_SUPER_BLOCK Super,
    struct ext4_inode *Raw, ULONG Number)
{
    ULONG i;
    Vcb->SuperBlock = Super;
    Vcb->BlockSize = 1024u << Super->s_log_block_size;
    Vcb->InodeSize = Super->s_inode_size;
    Vcb->sb.s_fs_info = &Vcb->sbi; Vcb->sb.s_priv = Vcb;
    Vcb->sb.s_blocksize = Vcb->BlockSize;
    Vcb->sb.s_blocksize_bits = 10 + Super->s_log_block_size;
    Vcb->sbi.s_es = Super; Vcb->sbi.s_inode_size = Super->s_inode_size;
    Vcb->sbi.s_csum_seed = Super->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED ?
        Super->s_checksum_seed : crc32c(~0u, Super->s_uuid, 16);
    for (i = 0; i < 4; ++i) Vcb->sbi.s_hash_seed[i] = Super->s_hash_seed[i];
    Parent->Inode.i_sb = &Vcb->sb; Parent->Inode.i_ino = Number;
    Ext2DecodeInode(&Parent->Inode, Raw);
}
/* Mode0 is the production linear scan with the new hint disabled. Mode1 uses
 * the same production body with the hint enabled. Mode2 probes the hint alone.
 * Parent size follows supplied logical blocks for isolated collision layouts. */
NTSTATUS TestLookup(PEXT2_SUPER_BLOCK Super, struct ext4_inode *Raw, ULONG Number,
    PUCHAR Blocks, ULONG Count, const UCHAR *Name, ULONG Bytes, ULONG Mode, LONG Fault,
    PULONG Inode, PULONG ReadCount, PUCHAR Canonical, PULONG CanonicalBytes)
{
    PEXT2_VCB vcb = NULL;
    PEXT2_MCB parent = NULL;
    struct dentry entry = {0};
    ULONG i;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    if (!Super || !Raw || !Blocks || !Count || Count > 512 || !Name || !Bytes || Bytes > 255 ||
        Super->s_log_block_size > 2) return status;
    vcb = Ext2AllocatePool(NonPagedPool, sizeof(*vcb), 0);
    parent = Ext2AllocatePool(NonPagedPool, sizeof(*parent), 0);
    heads = Ext2AllocatePool(NonPagedPool, Count * sizeof(*heads), 0);
    entry.d_name.name = Ext2AllocatePool(NonPagedPool, Bytes + 1, 0);
    if (!vcb || !parent || !heads || !entry.d_name.name) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    Setup(vcb, parent, Super, Raw, Number);
    parent->Inode.i_size = (LONGLONG)Count * vcb->BlockSize;
    for (i = 0; i < Count; ++i) {
        heads[i].b_data = (PCHAR)(Blocks + (SIZE_T)i * vcb->BlockSize);
        heads[i].b_size = vcb->BlockSize;
    }
    RtlCopyMemory(entry.d_name.name, Name, Bytes); entry.d_name.len = Bytes;
    blockCount = Count; reads = 0; failedBlock = Fault; *Inode = 0;
    if (Mode == 2) status = Ext4LookupIndexedExact(NULL, vcb, parent, Name, Bytes, Inode);
    else status = (Mode ? LookupOptimized : LookupBaseline)(NULL, vcb, parent, &entry, Inode);
    *ReadCount = reads;
    *CanonicalBytes = entry.d_name.len;
    RtlCopyMemory(Canonical, entry.d_name.name, entry.d_name.len);
    for (i = 0; i < Count; ++i) if (heads[i].b_count.counter) status = STATUS_INTERNAL_ERROR;
done:
    if (entry.d_name.name) Ext2FreePool(entry.d_name.name, 0);
    if (heads) Ext2FreePool(heads, 0);
    if (parent) Ext2FreePool(parent, 0);
    if (vcb) Ext2FreePool(vcb, 0);
    heads = NULL;
    return status;
}
ULONG TestLookupHash(PEXT2_SUPER_BLOCK Super, const char *Name, ULONG Bytes)
{
    struct dx_hash_info hash = {0};
    hash.hash_version = Super->s_def_hash_version + (Super->s_flags & EXT2_FLAGS_UNSIGNED_HASH ? 3 : 0);
    hash.seed = Super->s_hash_seed;
    return ext3_dirhash(Name, Bytes, &hash) ? MAXULONG : hash.hash;
}
VOID TestLookupChecksum(PEXT2_SUPER_BLOCK Super, struct ext4_inode *Raw, ULONG Number, PUCHAR Block, BOOLEAN Root)
{
    PEXT2_VCB vcb = Ext2AllocatePool(NonPagedPool, sizeof(*vcb), 0);
    PEXT2_MCB parent = Ext2AllocatePool(NonPagedPool, sizeof(*parent), 0);
    Setup(vcb, parent, Super, Raw, Number);
    if (Root) ext4_dx_csum_set(&parent->Inode, (struct ext4_dir_entry *)Block);
    else ext4_dirent_csum_set(&parent->Inode, (struct ext4_dir_entry *)Block);
    Ext2FreePool(parent, 0); Ext2FreePool(vcb, 0);
}
