/*
 * COPYRIGHT:        See COPYRIGHT.TXT
 * PROJECT:          Ext2 File System Driver for WinNT/2K/XP
 * FILE:             recover.c
 * PROGRAMMER:       Matt Wu <mattwu@163.com>
 * HOMEPAGE:         http://www.ext2fsd.com
 * UPDATE HISTORY:
 */

/* INCLUDES *****************************************************************/

#include <ext2fs.h>
#include <linux/jbd2.h>

/* GLOBALS ***************************************************************/

extern PEXT2_GLOBAL Ext2Global;

/* DEFINITIONS *************************************************************/

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, Ext2LoadInternalJournal)
#pragma alloc_text(PAGE, Ext2CheckJournal)
#pragma alloc_text(PAGE, Ext2RecoverJournal)
#endif

PEXT2_MCB
Ext2LoadInternalJournal(
    PEXT2_VCB         Vcb,
    ULONG             jNo
)
{
    PEXT2_MCB   Jcb = NULL;

    Jcb = Ext2AllocateMcb(Vcb, NULL, NULL, 0);
    if (!Jcb) {
        goto errorout;
    }

    Jcb->Inode.i_ino = jNo;
    Jcb->Inode.i_sb = &Vcb->sb;
    if (!Ext2LoadInode(Vcb, &Jcb->Inode)) {
        DbgBreak();
        Ext2FreeMcb(Vcb, Jcb);
        /* ext4-win, 2026-12-01: propagate a failed journal inode read. */
        Jcb = NULL;
        goto errorout;
    }

errorout:

    return Jcb;
}

INT
Ext2CheckJournal(
    PEXT2_VCB          Vcb,
    PULONG             jNo
)
{
    struct ext3_super_block* esb = NULL;

    /* check ext3 super block */
    esb = (struct ext3_super_block *)Vcb->SuperBlock;
    if (IsFlagOn(esb->s_feature_incompat,
                 EXT3_FEATURE_INCOMPAT_RECOVER)) {
        SetLongFlag(Vcb->Flags, VCB_JOURNAL_RECOVER);
    }

    /* must stop here if volume is read-only */
    if (IsVcbReadOnly(Vcb)) {
        goto errorout;
    }

    /* journal is external ? */
    if (esb->s_journal_inum == 0) {
        goto errorout;
    }

    /* oops: volume is corrupted */
    if (esb->s_journal_dev) {
        goto errorout;
    }

    /* return the journal inode number */
    *jNo = esb->s_journal_inum;

    return TRUE;

errorout:

    return FALSE;
}

/* Mount recovery owns the volume before any namespace or file cache is exposed.
 * It uses private buffers and lower-device I/O. Dirty replay pages never enter
 * Cache Manager, so a failed home write cannot be retried by buffer release. */
#include "ext4tx.h"
#include "ext4volume_tx.h"
#include "ext4orphancheck.h"
#include "ext4writemount.h"
#include "ext4inode_cache.h"
#include "ext4atomic_io.h"
#include <ntiologc.h>

typedef struct {
    PEXT2_VCB Vcb;
    ULONG Count;
    ULONGLONG *Map, *Sorted;
#ifdef EXT4_LAB_512N_SUPER
    BOOLEAN LabSuper, Preflight;
    NTSTATUS LabFailure;
    EXT2_SUPER_BLOCK LabBase;
    UCHAR *LabBeforeBlock, *LabScratch;
#endif
} EXT4_RECOVERY_CONTEXT;

static VOID RecoverySort(ULONGLONG *a, ULONG n)
{
    ULONG start = n / 2, end = n;
    while (end > 1) {
        ULONG root, child;
        ULONGLONG value;
        if (start) value = a[--start];
        else { value = a[--end]; a[end] = a[0]; }
        root = start;
        while ((ULONGLONG)root * 2 + 1 < end) {
            child = root * 2 + 1;
            if (child + 1 < end && a[child] < a[child + 1]) ++child;
            if (value >= a[child]) break;
            a[root] = a[child]; root = child;
        }
        a[root] = value;
    }
}

static BOOLEAN RecoveryHome(PVOID context, ULONGLONG block)
{
    EXT4_RECOVERY_CONTEXT *io = context;
    ULONG lo = 0, hi = io->Count;
    if (block >= ext3_blocks_count(io->Vcb->SuperBlock)) return FALSE;
    while (lo < hi) {
        ULONG mid = lo + (hi - lo) / 2;
        if (io->Sorted[mid] < block) lo = mid + 1;
        else hi = mid;
    }
    return lo == io->Count || io->Sorted[lo] != block;
}

static int RecoveryRead(PVOID context, unsigned int offset, struct buffer_head **out)
{
    EXT4_RECOVERY_CONTEXT *io = context;
    struct buffer_head *bh;
    NTSTATUS status;
    *out = NULL;
    if (offset >= io->Count) return -EIO;
    bh = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*bh) + io->Vcb->BlockSize, 'rJ4E');
    if (!bh) return -ENOMEM;
    RtlZeroMemory(bh, sizeof(*bh));
    bh->b_data = (char *)(bh + 1);
    bh->b_size = io->Vcb->BlockSize;
    status = Ext4RawVolumeRead(io->Vcb, io->Map[offset], bh->b_data);
    if (!NT_SUCCESS(status)) { ExFreePoolWithTag(bh, 'rJ4E'); return -EIO; }
    set_buffer_uptodate(bh);
    *out = bh;
    return 0;
}

static VOID RecoveryRelease(PVOID context, struct buffer_head *bh)
{
    UNREFERENCED_PARAMETER(context);
    if (bh) ExFreePoolWithTag(bh, 'rJ4E');
}

static int RecoveryWriteHome(PVOID context, ULONGLONG block, const VOID *data)
{
    EXT4_RECOVERY_CONTEXT *io = context;
    NTSTATUS status;
    if (!RecoveryHome(context, block)) return -EIO;
#ifdef EXT4_LAB_512N_SUPER
    if (io->LabSuper) {
        if (block == SUPER_BLOCK_OFFSET / io->Vcb->BlockSize) {
            status = Ext4LabPrepareRecoveredSuper(&io->LabBase, io->LabBeforeBlock,
                data, io->LabScratch, io->Vcb->BlockSize);
            if (!NT_SUCCESS(status)) { io->LabFailure = status; return -EIO; }
            data = io->LabScratch;
        }
        /* Preflight is a complete checksum/revoke-aware replay into a sink.
         * No earlier home may be changed before a later unsupported primary
         * image has been checked. The original journal is never rewritten. */
        if (io->Preflight) return 0;
    }
#endif
    status = Ext4RawVolumeWrite(io->Vcb, block, data);
#ifdef EXT4_LAB_512N_SUPER
    if (!NT_SUCCESS(status) && io->LabSuper) io->LabFailure = status;
#endif
    return NT_SUCCESS(status) ? 0 : -EIO;
}

static NTSTATUS RecoveryWrite(PVOID context, BOOLEAN log, ULONGLONG block, const UCHAR *data)
{
    EXT4_RECOVERY_CONTEXT *io = context;
    if (log ? block >= io->Count : !RecoveryHome(context, block)) return STATUS_DISK_CORRUPT_ERROR;
    return Ext4RawVolumeWrite(io->Vcb, log ? io->Map[(ULONG)block] : block, data);
}

static NTSTATUS RecoveryFlush(PVOID context)
{
#ifdef EXT4_LAB_512N_SUPER
    EXT4_RECOVERY_CONTEXT *io = context;
    if (io->LabSuper && io->Preflight) return STATUS_SUCCESS;
#endif
    return Ext2FlushDevice(((EXT4_RECOVERY_CONTEXT *)context)->Vcb);
}

static int RecoveryFlushInt(PVOID context)
{
    return NT_SUCCESS(RecoveryFlush(context)) ? 0 : -EIO;
}

NTSTATUS Ext4PurgeMountMetadata(PEXT2_VCB Vcb)
{
    struct rb_node *node;
    struct buffer_head *bh;
    NTSTATUS status = STATUS_SUCCESS;
    Ext4InvalidateInodeCache(Vcb);
    Ext2PutGroup(Vcb);
    ExAcquireResourceExclusiveLite(&Vcb->bd.bd_bh_lock, TRUE);
    for (node = rb_first(&Vcb->bd.bd_bh_root); node; node = rb_next(node)) {
        bh = container_of(node, struct buffer_head, b_rb_node);
        if (atomic_read(&bh->b_count) || buffer_dirty(bh)) { status = STATUS_DEVICE_BUSY; break; }
    }
    if (NT_SUCCESS(status)) {
        while ((node = rb_first(&Vcb->bd.bd_bh_root)) != NULL) {
            bh = container_of(node, struct buffer_head, b_rb_node);
            RemoveEntryList(&bh->b_link);
            buffer_head_remove(&Vcb->bd, bh);
            free_buffer_head(bh);
        }
    }
    ExReleaseResourceLite(&Vcb->bd.bd_bh_lock);
    if (NT_SUCCESS(status) && !CcPurgeCacheSection(&Vcb->SectionObject, NULL, 0, FALSE))
        status = STATUS_DEVICE_BUSY;
    return status;
}

static NTSTATUS RecoveryRecount(PEXT2_VCB Vcb, EXT2_SUPER_BLOCK *sb, ULONG groups)
{
    ULONGLONG blocks = 0, inodes = 0;
    ULONG i;
    for (i = 0; i < groups; ++i) {
        struct buffer_head *bh = NULL;
        struct ext4_group_desc *gd = ext4_get_group_desc(&Vcb->sb, i, &bh);
        ULONG freeBlocks, freeInodes;
        if (!gd || !bh) return STATUS_DISK_CORRUPT_ERROR;
        if (!ext4_group_desc_csum_verify(&Vcb->sb, i, gd)) {
            brelse(bh);
            return STATUS_DISK_CORRUPT_ERROR;
        }
        freeBlocks = ext4_free_blks_count(&Vcb->sb, gd);
        freeInodes = ext4_free_inodes_count(&Vcb->sb, gd);
        brelse(bh);
        if (freeBlocks > sb->s_blocks_per_group || freeInodes > sb->s_inodes_per_group)
            return STATUS_DISK_CORRUPT_ERROR;
        blocks += freeBlocks;
        inodes += freeInodes;
    }
    if (blocks > ext3_blocks_count(sb) || inodes > sb->s_inodes_count)
        return STATUS_DISK_CORRUPT_ERROR;
    ext3_free_blocks_count_set(sb, blocks);
    sb->s_free_inodes_count = (ULONG)inodes;
    if (sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
        sb->s_checksum = ext4_superblock_csum(sb);
    return STATUS_SUCCESS;
}

static NTSTATUS RecoverVolumeJournal(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb)
{
    EXT4_RECOVERY_CONTEXT io = {0};
    EXT4_TX_IO tx = {0};
    struct ext4_recovery_io callbacks = {0};
    journal_t *journal = NULL;
    PEXT2_MCB jcb = NULL;
    EXT2_SUPER_BLOCK checked;
    EXT2_MOUNT_GEOMETRY geometry;
    UCHAR *buffers = NULL, *super, *fs, *scratch;
    ULONG i, block, run;
    ULONG *orphanBlocks = NULL, orphanCount = 0;
    ULONG recoveryStage = 110;
    NTSTATUS status = STATUS_DISK_CORRUPT_ERROR;
    BOOLEAN revoke = FALSE;
    if (Vcb->McbTree || Vcb->OpenHandleCount || Vcb->OpenVolumeCount) return STATUS_DEVICE_BUSY;
#ifdef EXT4_LAB_512N_SUPER
    status = Ext4LabCheckRecoveryStart(Vcb->SuperBlock);
    if (!NT_SUCCESS(status)) return status;
#endif
    RtlCopyMemory(&checked, Vcb->SuperBlock, sizeof(checked));
    status = Ext4SetRecoveryFlag(&checked, FALSE);
    if (!NT_SUCCESS(status)) return status;
    status = Ext2CheckMount(&checked, Vcb->DiskGeometry.BytesPerSector,
                           Vcb->PartitionInformation.PartitionLength.QuadPart, &geometry);
    if (!NT_SUCCESS(status)) return status;
    if (geometry.ReadOnly) return STATUS_NOT_SUPPORTED;
    if (!(Vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER)) return STATUS_SUCCESS;
    io.Vcb = Vcb;
    jcb = Ext2LoadInternalJournal(Vcb, Vcb->SuperBlock->s_journal_inum);
    if (!jcb) return STATUS_DISK_CORRUPT_ERROR;
    status = STATUS_DISK_CORRUPT_ERROR;
    if (jcb->Inode.i_size <= 0 || jcb->Inode.i_size % Vcb->BlockSize ||
        (ULONGLONG)jcb->Inode.i_size / Vcb->BlockSize > MAXULONG / (2 * sizeof(ULONGLONG))) goto done;
    io.Count = (ULONG)((ULONGLONG)jcb->Inode.i_size / Vcb->BlockSize);
    if (io.Count < 2) goto done;
    io.Map = ExAllocatePoolWithTag(PagedPool, (SIZE_T)io.Count * 2 * sizeof(ULONGLONG), 'mJ4E');
    buffers = ExAllocatePoolWithTag(NonPagedPoolNx, (SIZE_T)Vcb->BlockSize * 3, 'bJ4E');
    journal = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*journal), 'jJ4E');
    if (!io.Map || !buffers || !journal) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    RtlZeroMemory(journal, sizeof(*journal));
    recoveryStage = 120;
    io.Sorted = io.Map + io.Count;
    for (i = 0; i < io.Count; ++i) {
        status = Ext2BlockMap(IrpContext, Vcb, jcb, i, FALSE, &block, &run);
        if (!NT_SUCCESS(status)) goto done;
        if (!block || block >= ext3_blocks_count(Vcb->SuperBlock) || !run) { status = STATUS_DISK_CORRUPT_ERROR; goto done; }
        io.Sorted[i] = io.Map[i] = block;
    }
    RecoverySort(io.Sorted, io.Count);
    for (i = 1; i < io.Count; ++i) {
        if (io.Sorted[i] == io.Sorted[i-1]) { status = STATUS_DISK_CORRUPT_ERROR; goto done; }
    }
    Ext2FreeMcb(Vcb, jcb); jcb = NULL;
    recoveryStage = 130;
    status = Ext4PurgeMountMetadata(Vcb);
    if (!NT_SUCCESS(status)) goto done;
    super = buffers; fs = super + Vcb->BlockSize; scratch = fs + Vcb->BlockSize;
#ifdef EXT4_LAB_512N_SUPER
    if (Ext4AtomicLabSuper(Vcb->AtomicIo)) {
        io.LabSuper = TRUE;
        RtlCopyMemory(&io.LabBase, Vcb->SuperBlock, sizeof(io.LabBase));
        io.LabBeforeBlock = fs; io.LabScratch = scratch;
        status = Ext4RawVolumeRead(Vcb, SUPER_BLOCK_OFFSET / Vcb->BlockSize, fs);
        if (!NT_SUCCESS(status)) goto done;
        if (RtlCompareMemory(fs + SUPER_BLOCK_OFFSET % Vcb->BlockSize,
                             &io.LabBase, sizeof(io.LabBase)) != sizeof(io.LabBase)) {
            status = STATUS_VERIFY_REQUIRED; goto done;
        }
    }
#endif
    recoveryStage = 140;
    status = Ext4RawVolumeRead(Vcb, io.Map[0], super);
    if (!NT_SUCCESS(status)) goto done;
    status = Ext4CheckJournalFormat(super, Vcb->BlockSize, io.Count, FALSE);
    if (!NT_SUCCESS(status)) goto done;
    if (RtlCompareMemory(((journal_superblock_t *)super)->s_uuid, Vcb->SuperBlock->s_uuid, 16) != 16) {
        status = STATUS_DISK_CORRUPT_ERROR;
        goto done;
    }
    journal->j_superblock = (journal_superblock_t *)super;
    journal->j_blocksize = Vcb->BlockSize;
    journal->j_maxlen = journal->j_last = be32_to_cpu(journal->j_superblock->s_maxlen);
    journal->j_first = be32_to_cpu(journal->j_superblock->s_first);
    journal->j_format_version = 2;
    journal->j_csum_seed = crc32c(~0u, journal->j_superblock->s_uuid, 16);
    callbacks.context = &io; callbacks.read_log = RecoveryRead; callbacks.release = RecoveryRelease;
    callbacks.write_home = RecoveryWriteHome; callbacks.flush = RecoveryFlushInt;
    journal->j_recovery_io = &callbacks;
    if (jbd2_journal_init_revoke(journal, 256)) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    revoke = TRUE;
    recoveryStage = 150;
#ifdef EXT4_LAB_512N_SUPER
    if (io.LabSuper) {
        io.Preflight = TRUE;
        if (jbd2_journal_recover(journal)) {
            status = NT_SUCCESS(io.LabFailure) ? STATUS_DISK_CORRUPT_ERROR : io.LabFailure;
            goto done;
        }
        io.Preflight = FALSE;
    }
#endif
    if (jbd2_journal_recover(journal)) {
        status = STATUS_DISK_CORRUPT_ERROR;
#ifdef EXT4_LAB_512N_SUPER
        if (io.LabSuper && !NT_SUCCESS(io.LabFailure)) status = io.LabFailure;
#endif
        goto done;
    }
    recoveryStage = 160;
    status = Ext4RawVolumeRead(Vcb, SUPER_BLOCK_OFFSET / Vcb->BlockSize, fs);
    if (!NT_SUCCESS(status)) goto done;
    RtlCopyMemory(&checked, fs + SUPER_BLOCK_OFFSET % Vcb->BlockSize, sizeof(checked));
    if (RtlCompareMemory(checked.s_uuid, Vcb->SuperBlock->s_uuid, sizeof(checked.s_uuid)) != sizeof(checked.s_uuid) ||
        checked.s_journal_inum != Vcb->SuperBlock->s_journal_inum ||
        checked.s_journal_dev != Vcb->SuperBlock->s_journal_dev ||
        checked.s_log_block_size != Vcb->SuperBlock->s_log_block_size ||
        ext3_blocks_count(&checked) != ext3_blocks_count(Vcb->SuperBlock) ||
        checked.s_feature_compat != Vcb->SuperBlock->s_feature_compat ||
        ((checked.s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED) &&
         checked.s_checksum_seed != Vcb->SuperBlock->s_checksum_seed) ||
        (checked.s_feature_incompat & ~EXT4_FEATURE_INCOMPAT_RECOVER) !=
            (Vcb->SuperBlock->s_feature_incompat & ~EXT4_FEATURE_INCOMPAT_RECOVER) ||
        checked.s_feature_ro_compat != Vcb->SuperBlock->s_feature_ro_compat) {
        status = STATUS_DISK_CORRUPT_ERROR;
        goto done;
    }
    status = Ext4SetRecoveryFlag(&checked, FALSE);
    if (!NT_SUCCESS(status)) goto done;
    /* Journal replay may publish an orphan head or a changed format. */
    status = Ext2CheckMount(&checked, Vcb->DiskGeometry.BytesPerSector,
                           Vcb->PartitionInformation.PartitionLength.QuadPart, &geometry);
    if (!NT_SUCCESS(status) || geometry.ReadOnly) { status = STATUS_VOLUME_DIRTY; goto done; }
    /* Linux keeps primary superblock counters in memory while mounted.
     * Replay restores authoritative group counters before a clean close. */
    recoveryStage = 170;
    status = Ext4PurgeMountMetadata(Vcb);
    if (!NT_SUCCESS(status)) goto done;
    RtlCopyMemory(Vcb->SuperBlock, fs + SUPER_BLOCK_OFFSET % Vcb->BlockSize, sizeof(checked));
    if (!Ext2LoadGroup(Vcb)) { status = STATUS_DISK_CORRUPT_ERROR; goto done; }
    recoveryStage = 180;
    status = Ext4CheckEmptyOrphanFile(Vcb, &orphanBlocks, &orphanCount);
    if (!NT_SUCCESS(status)) goto done;
    Ext4FreeOrphanCheckBlocks(orphanBlocks);
    orphanBlocks = NULL;
    status = RecoveryRecount(Vcb, (EXT2_SUPER_BLOCK *)(fs + SUPER_BLOCK_OFFSET % Vcb->BlockSize),
                             geometry.GroupCount);
    if (!NT_SUCCESS(status)) goto done;
    tx.Context = &io; tx.BlockBytes = Vcb->BlockSize; tx.FsBlocks = ext3_blocks_count(&checked);
    tx.JournalBlocks = io.Count; tx.Write = RecoveryWrite; tx.FlushDevice = RecoveryFlush; tx.IsHomeBlock = RecoveryHome;
#ifdef EXT4_LAB_512N_SUPER
    if (io.LabSuper) tx.LabSuperBase = &io.LabBase;
#endif
    if (journal->j_superblock->s_start) {
        recoveryStage = 190;
        status = Ext4CheckpointRecoveredJournal(&tx, super, journal->j_transaction_sequence, scratch, Vcb->BlockSize);
        if (!NT_SUCCESS(status)) goto done;
    }
    recoveryStage = 200;
    status = Ext4FinishOrderedVolume(&tx, fs, super, scratch, Vcb->BlockSize);
    if (!NT_SUCCESS(status)) goto done;
    recoveryStage = 210;
    status = Ext4PurgeMountMetadata(Vcb);
    if (!NT_SUCCESS(status)) goto done;
    RtlCopyMemory(Vcb->SuperBlock, fs + SUPER_BLOCK_OFFSET % Vcb->BlockSize, sizeof(checked));
    if (!Ext2LoadGroup(Vcb)) { status = STATUS_DISK_CORRUPT_ERROR; goto done; }
    ClearLongFlag(Vcb->Flags, VCB_JOURNAL_RECOVER);
done:
    if (!NT_SUCCESS(status)) {
        PIO_ERROR_LOG_PACKET packet = IoAllocateErrorLogEntry(Ext2Global->DiskdevObject,
            (UCHAR)(sizeof(IO_ERROR_LOG_PACKET) + 2 * sizeof(ULONG)));
        if (packet) {
            packet->ErrorCode = IO_ERR_DRIVER_ERROR;
            packet->FinalStatus = status;
            packet->UniqueErrorValue = recoveryStage;
            packet->DumpDataSize = 2 * sizeof(ULONG);
            packet->DumpData[0] = recoveryStage;
            packet->DumpData[1] = status;
            IoWriteErrorLogEntry(packet);
        }
    }
    Ext4FreeOrphanCheckBlocks(orphanBlocks);
    if (jcb) Ext2FreeMcb(Vcb, jcb);
    if (revoke) { jbd2_journal_clear_revoke(journal); jbd2_journal_destroy_revoke(journal); }
    if (journal) ExFreePoolWithTag(journal, 'jJ4E');
    if (buffers) ExFreePoolWithTag(buffers, 'bJ4E');
    if (io.Map) ExFreePoolWithTag(io.Map, 'mJ4E');
    return status;
}

NTSTATUS Ext4RecoverVolumeJournal(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb)
{
    NTSTATUS status = RecoverVolumeJournal(IrpContext, Vcb);
    if (!NT_SUCCESS(status))
        Ext4RecordWriteDiagnostic(Vcb, EXT4_DIAG_RECOVERY, status, 0, 0, 0);
    return status;
}

INT Ext2RecoverJournal(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb)
{
    return NT_SUCCESS(Ext4RecoverVolumeJournal(IrpContext, Vcb)) ? 0 : -EIO;
}
