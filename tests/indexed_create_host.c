/* SPDX-License-Identifier: GPL-2.0-only
 * No devices or kernel hooks: production create/meta/JBD2 bodies below operate
 * on a caller-owned Linux image, with memory-only Cache Manager/I/O boundaries. */
#include "ext2fs.h"
#include "ext4namespace_tx.h"
#include "ext4indexed_dir.h"
#include "ext4meta_tx.h"
#include "ext4volume_tx.h"
#include "ext4growth_tx.h"
#include "ext4inode_cache.h"
#include "ext4write_cache.h"
#include "ext4open.h"
#include "ext4lookup.h"
#include "linux/ext4_xattr.h"
#include "needs_acl.inc"
__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);

static PUCHAR disk, cache;
static ULONGLONG diskBytes;
static ULONG bs, journalCount, journal[4096], metrics[11];
static EXT4_TX_IO io;
static PUCHAR journalSuper, transactionScratch;
void unlock_buffer(struct buffer_head *Buffer) { UNREFERENCED_PARAMETER(Buffer); }
void __lock_buffer(struct buffer_head *Buffer) { UNREFERENCED_PARAMETER(Buffer); }
VOID Ext4InvalidateIdentityCache(VOID) { }
PVOID Ext2AllocatePool(POOL_TYPE Type, SIZE_T Bytes, ULONG Tag)
{ UNREFERENCED_PARAMETER(Type); UNREFERENCED_PARAMETER(Tag); return HeapAlloc(GetProcessHeap(), 8, Bytes); }
VOID Ext2FreePool(PVOID P, ULONG Tag)
{ UNREFERENCED_PARAMETER(Tag); if (P) HeapFree(GetProcessHeap(), 0, P); }
VOID Ext4BeginInodeCacheWrite(PEXT2_VCB Vcb) { UNREFERENCED_PARAMETER(Vcb); ++metrics[0]; }
VOID Ext4EndInodeCacheWrite(PEXT2_VCB Vcb) { UNREFERENCED_PARAMETER(Vcb); ++metrics[1]; }
VOID Ext2ClearAllExtents(PLARGE_MCB Zone) { UNREFERENCED_PARAMETER(Zone); ++metrics[6]; }
NTSTATUS Ext4PublishWriteCaches(PEXT2_FCB Fcb, PFILE_OBJECT FileObject)
{ UNREFERENCED_PARAMETER(Fcb); UNREFERENCED_PARAMETER(FileObject); ++metrics[7]; return STATUS_SUCCESS; }
VOID Ext2SetInodeTime(PLARGE_INTEGER Now, PULONG Seconds, PULONG Extra)
{ UNREFERENCED_PARAMETER(Now); *Seconds = 1796000000; *Extra = 0; }
static VOID HostTime(PLARGE_INTEGER Now) { Now->QuadPart = 134404736000000000LL; }
static BOOLEAN HostPurge(PSECTION_OBJECT_POINTERS Section, PLARGE_INTEGER Offset, ULONG Length, BOOLEAN Uninitialize)
{ UNREFERENCED_PARAMETER(Section); UNREFERENCED_PARAMETER(Offset); UNREFERENCED_PARAMETER(Length);
  UNREFERENCED_PARAMETER(Uninitialize); ++metrics[5]; return TRUE; }
static BOOLEAN HostPin(PFILE_OBJECT File, PLARGE_INTEGER Offset, ULONG Length, ULONG Flags, PVOID *Bcb, PVOID *Image)
{ UNREFERENCED_PARAMETER(File); UNREFERENCED_PARAMETER(Flags);
  if (Offset->QuadPart < 0 || (ULONGLONG)Offset->QuadPart + Length > diskBytes) return FALSE;
  *Bcb = *Image = cache + Offset->QuadPart; return TRUE; }
static VOID HostUnpin(PVOID Bcb) { UNREFERENCED_PARAMETER(Bcb); }
struct ext4_group_desc *ext4_get_group_desc(struct super_block *Sb, unsigned int Group, struct buffer_head **Reference)
{
    PEXT2_VCB vcb = Sb->s_priv;
    ULONGLONG offset = (vcb->SuperBlock->s_first_data_block + 1ULL) * bs + (ULONGLONG)Group * vcb->sbi.s_desc_size;
    struct buffer_head *bh;
    if (Group >= vcb->sbi.s_groups_count || offset + vcb->sbi.s_desc_size > diskBytes) return NULL;
    bh = Ext2AllocatePool(NonPagedPool, sizeof(*bh), 0);
    if (!bh) return NULL;
    bh->b_blocknr = offset / bs; bh->b_data = (PCHAR)(cache + bh->b_blocknr * bs); bh->b_size = bs;
    *Reference = bh;
    return (struct ext4_group_desc *)(cache + offset);
}
void __brelse(struct buffer_head *Bh) { Ext2FreePool(Bh, 0); }
BOOLEAN Ext2GetInodeLba(PEXT2_VCB Vcb, ULONG Number, PLONGLONG Offset)
{
    ULONG group, bit;
    struct buffer_head *bh = NULL;
    struct ext4_group_desc *gd;
    ULONGLONG table;
    if (!Number || Number > Vcb->SuperBlock->s_inodes_count) return FALSE;
    group = (Number - 1) / Vcb->SuperBlock->s_inodes_per_group;
    bit = (Number - 1) % Vcb->SuperBlock->s_inodes_per_group;
    gd = ext4_get_group_desc(&Vcb->sb, group, &bh);
    if (!gd) return FALSE;
    table = ext4_inode_table(&Vcb->sb, gd);
    brelse(bh);
    *Offset = table * bs + (ULONGLONG)bit * Vcb->InodeSize;
    return *Offset >= 0 && (ULONGLONG)*Offset + Vcb->InodeSize <= diskBytes;
}
BOOLEAN Ext4VolumeHomeBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home)
{
    ULONG i;
    UNREFERENCED_PARAMETER(Session);
    if (Home >= diskBytes / bs) return FALSE;
    for (i = 0; i < journalCount; ++i) if (journal[i] == Home) return FALSE;
    return TRUE;
}
BOOLEAN Ext4VolumeDataBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home)
{ return Home && Ext4VolumeHomeBlock(Session, Home); }
NTSTATUS Ext4RawVolumeRead(PEXT2_VCB Vcb, ULONGLONG Home, PUCHAR Image)
{ UNREFERENCED_PARAMETER(Vcb); if (Home >= diskBytes / bs) return STATUS_END_OF_FILE;
  RtlCopyMemory(Image, disk + Home * bs, bs); return STATUS_SUCCESS; }
static NTSTATUS WriteBlock(PVOID Context, BOOLEAN Journal, ULONGLONG Block, const UCHAR *Image)
{
    ULONGLONG home = Block;
    UNREFERENCED_PARAMETER(Context);
    if (Journal) { if (Block >= journalCount) return STATUS_DISK_CORRUPT_ERROR; home = journal[Block]; }
    if (home >= diskBytes / bs) return STATUS_DISK_CORRUPT_ERROR;
    RtlCopyMemory(disk + home * bs, Image, bs); ++metrics[3]; return STATUS_SUCCESS;
}
static NTSTATUS Flush(PVOID Context) { UNREFERENCED_PARAMETER(Context); ++metrics[4]; return STATUS_SUCCESS; }
static BOOLEAN IsHome(PVOID Context, ULONGLONG Home)
{ UNREFERENCED_PARAMETER(Context); return Ext4VolumeHomeBlock(NULL, Home); }
static VOID DirtySuper(PEXT2_SUPER_BLOCK Super)
{
    Super->s_feature_incompat |= EXT4_FEATURE_INCOMPAT_RECOVER;
    if (Super->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
        Super->s_checksum = ext4_superblock_csum(Super);
}
NTSTATUS Ext4VolumeCommit(EXT4_VOLUME_TX *Session, const EXT4_TX_BLOCK *Data, ULONG DataCount,
    const EXT4_TX_BLOCK *Rows, ULONG Count)
{
    ULONG i;
    UNREFERENCED_PARAMETER(Session);
    /* Model a session's already-durable dirty admission only at the commit
     * boundary, so refusal tests can prove no transaction or output mutation. */
    DirtySuper((PEXT2_SUPER_BLOCK)(disk + 1024));
    for (i = 0; i < Count; ++i) if (Rows[i].Home == 1024 / bs)
        DirtySuper((PEXT2_SUPER_BLOCK)(Rows[i].Image + 1024 % bs));
    ++metrics[2];
    return Ext4CommitOrdered(&io, journalSuper, Data, DataCount, Rows, Count, transactionScratch, 3 * bs);
}
NTSTATUS Ext4AllocateRun(PEXT2_VCB Vcb, EXT4_META_TX *Tx, ULONG Wanted, PULONGLONG Home, PULONG Count)
{ UNREFERENCED_PARAMETER(Vcb); UNREFERENCED_PARAMETER(Tx); UNREFERENCED_PARAMETER(Wanted);
  UNREFERENCED_PARAMETER(Home); UNREFERENCED_PARAMETER(Count); return STATUS_NOT_SUPPORTED; }
NTSTATUS Ext4InsertInitializedExtent(struct inode *Candidate, ULONG Logical, ULONG Count, ULONGLONG Home)
{ UNREFERENCED_PARAMETER(Candidate); UNREFERENCED_PARAMETER(Logical); UNREFERENCED_PARAMETER(Count);
  UNREFERENCED_PARAMETER(Home); return STATUS_NOT_SUPPORTED; }

#define CcPinRead HostPin
#define CcUnpinData HostUnpin
#define CcPurgeCacheSection HostPurge
#define KeQuerySystemTime HostTime
#include "../Ext4Fsd/ext3/namespace_tx.c"
#include "../Ext4Fsd/ext3/meta_tx.c"
#include "../Ext4Fsd/jbd2/ordered.c"
#undef CcPinRead
#undef CcUnpinData
#undef CcPurgeCacheSection
#undef KeQuerySystemTime

ULONG TestIndexedHash(const UCHAR *Super, ULONG Version, const UCHAR *Name, ULONG Bytes)
{
    const EXT2_SUPER_BLOCK *sb = (const EXT2_SUPER_BLOCK *)Super;
    struct dx_hash_info hash = {0};
    hash.hash_version = Version + ((sb->s_flags & EXT2_FLAGS_UNSIGNED_HASH) ? 3 : 0);
    hash.seed = (ULONG *)sb->s_hash_seed;
    ext3_dirhash((const char *)Name, Bytes, &hash);
    return hash.hash;
}

NTSTATUS TestIndexedCreate(PUCHAR Image, ULONGLONG Size, ULONG Directory,
    const WCHAR *Name, ULONG NameBytes, UCHAR Mode, PULONG Counts)
{
    PEXT2_VCB vcb = Ext2AllocatePool(NonPagedPool, sizeof(*vcb), 0);
    PEXT2_FCB fcb = Ext2AllocatePool(NonPagedPool, sizeof(*fcb), 0);
    PEXT2_MCB mcb = Ext2AllocatePool(NonPagedPool, sizeof(*mcb), 0);
    struct inode node = {0}, journalNode = {0};
    struct ext4_inode_info unused = {0};
    LONGLONG offset;
    UNICODE_STRING name;
    ULONG logical;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    cache = journalSuper = transactionScratch = NULL; journalCount = 0;
    RtlZeroMemory(metrics, sizeof(metrics)); RtlZeroMemory(&io, sizeof(io));
    disk = Image; diskBytes = Size;
    if (!vcb || !fcb || !mcb || Size < 2048 || NameBytes > 510) goto done;
    cache = Ext2AllocatePool(NonPagedPool, (SIZE_T)Size, 0);
    if (!cache) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    RtlCopyMemory(cache, disk, (SIZE_T)Size);
    vcb->SuperBlock = (PEXT2_SUPER_BLOCK)(cache + 1024);
    if (vcb->SuperBlock->s_magic != EXT2_SUPER_MAGIC || vcb->SuperBlock->s_log_block_size > 2) goto done;
    bs = vcb->BlockSize = 1024u << vcb->SuperBlock->s_log_block_size;
    vcb->InodeSize = vcb->SuperBlock->s_inode_size;
    vcb->VolumeTx = (EXT4_VOLUME_TX *)1;
    vcb->sb.s_fs_info = &vcb->sbi; vcb->sb.s_priv = vcb;
    vcb->sb.s_blocksize = bs; vcb->sb.s_blocksize_bits = 10 + vcb->SuperBlock->s_log_block_size;
    vcb->sbi.s_es = vcb->SuperBlock; vcb->sbi.s_inode_size = vcb->InodeSize;
    vcb->sbi.s_desc_size = vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT ? vcb->SuperBlock->s_desc_size : 32;
    vcb->sbi.s_groups_count = (ULONG)((Size / bs - vcb->SuperBlock->s_first_data_block +
        vcb->SuperBlock->s_blocks_per_group - 1) / vcb->SuperBlock->s_blocks_per_group);
    vcb->sbi.s_csum_seed = vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED ?
        vcb->SuperBlock->s_checksum_seed : crc32c(~0u, vcb->SuperBlock->s_uuid, 16);
    if (!Ext2GetInodeLba(vcb, Directory, &offset)) goto done;
    node.i_ino = Directory; node.i_sb = &vcb->sb; Ext2DecodeInode(&node, (struct ext4_inode *)(cache + offset));
    node.i_needs_acl = Ext2NeedsAcl((struct ext4_inode *)(cache + offset), vcb->InodeSize, &node.i_has_default_acl);
    if (!ext4_inode_csum_verify(&node, (struct ext4_inode *)(cache + offset), &unused)) goto done;
    if (!Ext2GetInodeLba(vcb, vcb->SuperBlock->s_journal_inum, &offset)) goto done;
    journalNode.i_sb = &vcb->sb; Ext2DecodeInode(&journalNode, (struct ext4_inode *)(cache + offset));
    journalCount = (ULONG)(journalNode.i_size / bs);
    if (!journalCount || journalCount > RTL_NUMBER_OF(journal)) goto done;
    for (logical = 0; logical < journalCount; ++logical) {
        ULONGLONG home;
        if (!NT_SUCCESS(Ext4DirectoryBlockHome(&journalNode, logical, &home)) || home >= Size / bs) goto done;
        journal[logical] = (ULONG)home;
    }
    journalSuper = Ext2AllocatePool(NonPagedPool, bs, 0);
    transactionScratch = Ext2AllocatePool(NonPagedPool, 3 * bs, 0);
    if (!journalSuper || !transactionScratch) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    RtlCopyMemory(journalSuper, disk + journal[0] * bs, bs);
    status = Ext4CheckJournalFormat(journalSuper, bs, journalCount, TRUE);
    if (!NT_SUCCESS(status)) goto done;
    io.BlockBytes = bs; io.JournalBlocks = journalCount; io.FsBlocks = Size / bs;
    io.Write = WriteBlock; io.FlushDevice = Flush; io.IsHomeBlock = IsHome; io.CommitUnixSeconds = 1796000000;
    mcb->FileAttr = FILE_ATTRIBUTE_DIRECTORY; mcb->Inode = node; fcb->Mcb = mcb; fcb->Inode = &mcb->Inode; fcb->Vcb = vcb;
    fcb->SectionObject.DataSectionObject = (PVOID)1;
    name.Buffer = (PWSTR)Name; name.Length = name.MaximumLength = (USHORT)NameBytes;
    if (Mode == 2) {
        UCHAR encoded[255]; ULONG bytes, position; ULONGLONG home; BOOLEAN split;
        status = Ext4NamespaceName(&name, encoded, &bytes);
        if (NT_SUCCESS(status)) status = Ext4FindIndexedSlot(vcb, fcb->Inode, encoded, bytes, &home, &position, &split);
        if (NT_SUCCESS(status)) { metrics[9] = (ULONG)home; metrics[10] = position; }
        goto done;
    }
    status = Mode == 1 ? Ext4CreateDirectoryTx(vcb, fcb, &name, 1000, 1000) :
        Ext4CreateRegularTx(vcb, fcb, &name, 1000, 1000);
    metrics[8] = (ULONG)(fcb->Inode->i_version - node.i_version);
    if (NT_SUCCESS(status)) status = Ext4FinishOrderedVolume(&io, disk + (1024 / bs) * bs,
        journalSuper, transactionScratch, 3 * bs);
done:
    if (Counts) RtlCopyMemory(Counts, metrics, sizeof(metrics));
    Ext2FreePool(transactionScratch, 0); Ext2FreePool(journalSuper, 0); Ext2FreePool(cache, 0);
    Ext2FreePool(mcb, 0); Ext2FreePool(fcb, 0); Ext2FreePool(vcb, 0);
    return status;
}
