/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4growth_tx.h"
#include "ext4truncate_tx.h"
#include "ext4write_cache.h"
#include "ext4open.h"

static NTSTATUS ValidateLeaf(PEXT2_VCB Vcb, struct inode *Inode)
{
    EXT4_EXTENT_HEADER *header = get_ext4_header(Inode);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    ULONGLONG previous = 0;
    ULONG i, j;
    if (header->eh_magic != EXT4_EXT_MAGIC || header->eh_depth || header->eh_max != 4 || header->eh_entries > 4)
        return STATUS_NOT_SUPPORTED;
    for (i = 0; i < header->eh_entries; ++i) {
        ULONG count = extents[i].ee_len > 32768 ? extents[i].ee_len - 32768 : extents[i].ee_len;
        ULONGLONG home = ((ULONGLONG)extents[i].ee_start_hi << 32) | extents[i].ee_start_lo;
        ULONGLONG end = (ULONGLONG)extents[i].ee_block + count;
        if (!count || !home || end > 0x100000000ULL || extents[i].ee_block < previous)
            return STATUS_FILE_CORRUPT_ERROR;
        previous = end;
        for (j = 0; j < count; ++j)
            if (!Ext4VolumeDataBlock(Vcb->VolumeTx, home + j)) return STATUS_FILE_CORRUPT_ERROR;
        for (j = 0; j < i; ++j) {
            ULONGLONG other = ((ULONGLONG)extents[j].ee_start_hi << 32) | extents[j].ee_start_lo;
            ULONG length = extents[j].ee_len > 32768 ? extents[j].ee_len - 32768 : extents[j].ee_len;
            if (home < other + length && other < home + count) return STATUS_FILE_CORRUPT_ERROR;
        }
    }
    return STATUS_SUCCESS;
}

/* A partial data block is journaled with the size change so a crash cannot
 * expose the new zeroed tail with the old on-disk EOF. */
static NTSTATUS ZeroTail(EXT4_META_TX *Transaction, struct inode *Inode, ULONGLONG From)
{
    PEXT2_VCB Vcb = Transaction->Vcb;
    EXT4_EXTENT_HEADER *header = get_ext4_header(Inode);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    ULONGLONG logical = From / Vcb->BlockSize;
    ULONG i, offset = (ULONG)(From % Vcb->BlockSize);
    if (!offset) return STATUS_SUCCESS;
    for (i = 0; i < header->eh_entries; ++i) {
        ULONG count = extents[i].ee_len;
        ULONGLONG first = extents[i].ee_block;
        UCHAR *image;
        ULONGLONG home;
        NTSTATUS status;
        if (count > 32768) continue; /* Unwritten extents already read as zero. */
        if (logical < first || logical >= first + count) continue;
        home = (((ULONGLONG)extents[i].ee_start_hi << 32) | extents[i].ee_start_lo) + logical - first;
        status = Ext4MetaTxBlock(Transaction, home, &image);
        if (!NT_SUCCESS(status)) return status;
        RtlZeroMemory(image + offset, Vcb->BlockSize - offset);
        return STATUS_SUCCESS;
    }
    return STATUS_SUCCESS; /* A hole has no stored tail. */
}

static NTSTATUS ShrinkLeaf(EXT4_META_TX *Transaction, struct inode *Candidate, ULONGLONG Blocks)
{
    EXT4_EXTENT_HEADER *header = get_ext4_header(Candidate);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    ULONG i, used = 0;
    ULONGLONG released = 0;
    for (i = 0; i < header->eh_entries; ++i) {
        EXT4_EXTENT extent = extents[i];
        BOOLEAN unwritten = extent.ee_len > 32768;
        ULONG length = extent.ee_len - (unwritten ? 32768 : 0);
        ULONG kept = extent.ee_block >= Blocks ? 0 : (ULONG)min((ULONGLONG)length, Blocks - extent.ee_block);
        if (kept < length) {
            ULONGLONG home = ((ULONGLONG)extent.ee_start_hi << 32) | extent.ee_start_lo;
            NTSTATUS status = Ext4FreeRun(Transaction->Vcb, Transaction, home + kept, length - kept);
            if (!NT_SUCCESS(status)) return status;
            released += length - kept;
        }
        if (kept) {
            extent.ee_len = (USHORT)(kept + (unwritten ? 32768 : 0));
            extents[used++] = extent;
        }
    }
    if (released > Candidate->i_blocks / (Transaction->Vcb->BlockSize / 512))
        return STATUS_FILE_CORRUPT_ERROR;
    Candidate->i_blocks -= released * (Transaction->Vcb->BlockSize / 512);
    RtlZeroMemory(extents + used, (4 - used) * sizeof(*extents));
    header->eh_entries = (USHORT)used;
    return STATUS_SUCCESS;
}

static NTSTATUS ZeroExtension(EXT4_META_TX *Transaction, struct inode *Inode, ULONGLONG To)
{
    PEXT2_VCB Vcb = Transaction->Vcb;
    EXT4_EXTENT_HEADER *header = get_ext4_header(Inode);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    ULONG i;
    for (i = 0; i < header->eh_entries; ++i) {
        ULONGLONG first, end, logical;
        if (extents[i].ee_len > 32768) continue;
        first = max((ULONGLONG)extents[i].ee_block, (ULONGLONG)Inode->i_size / Vcb->BlockSize);
        end = min((ULONGLONG)extents[i].ee_block + extents[i].ee_len, (To + Vcb->BlockSize - 1) / Vcb->BlockSize);
        for (logical = first; logical < end; ++logical) {
            ULONGLONG home = (((ULONGLONG)extents[i].ee_start_hi << 32) | extents[i].ee_start_lo) + logical - extents[i].ee_block;
            ULONG offset = logical == (ULONGLONG)Inode->i_size / Vcb->BlockSize ? (ULONG)(Inode->i_size % Vcb->BlockSize) : 0;
            UCHAR *image;
            NTSTATUS status = Ext4MetaTxBlock(Transaction, home, &image);
            if (!NT_SUCCESS(status)) return status;
            RtlZeroMemory(image + offset, Vcb->BlockSize - offset);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS Ext4StageTruncateTx(EXT4_META_TX *Transaction, struct inode *Candidate, ULONGLONG Size)
{
    NTSTATUS status;
    if (!Transaction || !Transaction->Vcb || !Candidate || Size > Candidate->i_size)
        return STATUS_INVALID_PARAMETER;
    status = ValidateLeaf(Transaction->Vcb, Candidate);
    if (!NT_SUCCESS(status)) return status;
    status = ZeroTail(Transaction, Candidate, Size);
    if (!NT_SUCCESS(status)) return status;
    status = ShrinkLeaf(Transaction, Candidate, (Size + Transaction->Vcb->BlockSize - 1) / Transaction->Vcb->BlockSize);
    if (NT_SUCCESS(status)) Candidate->i_size = Size;
    return status;
}

NTSTATUS Ext4StageZeroRangeTx(EXT4_META_TX *Transaction, struct inode *Inode,
                            ULONGLONG From, ULONGLONG To)
{
    PEXT2_VCB Vcb = Transaction->Vcb;
    EXT4_EXTENT_HEADER *header = get_ext4_header(Inode);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    ULONG i;
    NTSTATUS status = ValidateLeaf(Vcb, Inode);
    if (!NT_SUCCESS(status) || To < From) return NT_SUCCESS(status) ? STATUS_INVALID_PARAMETER : status;
    if (To == From) return STATUS_SUCCESS;
    for (i = 0; i < header->eh_entries; ++i) {
        ULONGLONG first, end, logical;
        if (extents[i].ee_len > 32768) continue;
        first = max((ULONGLONG)extents[i].ee_block, From / Vcb->BlockSize);
        end = min((ULONGLONG)extents[i].ee_block + extents[i].ee_len, (To + Vcb->BlockSize - 1) / Vcb->BlockSize);
        for (logical = first; logical < end; ++logical) {
            ULONGLONG blockStart = logical * Vcb->BlockSize;
            ULONGLONG home = (((ULONGLONG)extents[i].ee_start_hi << 32) | extents[i].ee_start_lo) + logical - extents[i].ee_block;
            ULONG offset = (ULONG)(max(From, blockStart) - blockStart);
            ULONG bytes = (ULONG)(min(To, blockStart + Vcb->BlockSize) - blockStart) - offset;
            UCHAR *image;
            status = Ext4MetaTxBlock(Transaction, home, &image);
            if (!NT_SUCCESS(status)) return status;
            RtlZeroMemory(image + offset, bytes);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ResizeFile(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                          PEXT2_FCB Fcb, LONGLONG Size, BOOLEAN TrimAllocation, BOOLEAN Overwrite)
{
    EXT4_META_TX transaction = {0};
    struct inode candidate;
    PFILE_OBJECT file = IrpContext->FileObject;
    LARGE_INTEGER zero = {0}, now;
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    BOOLEAN volumeLocked = FALSE, fileLocked = FALSE;
    ULONGLONG finalSize;
    if (Size < 0) return STATUS_INVALID_PARAMETER;
    if (!file->WriteAccess || !file->FsContext2) return STATUS_ACCESS_DENIED;
    if ((ULONGLONG)Size > 0xffffffffULL * Vcb->BlockSize) return STATUS_FILE_TOO_LARGE;
    __try {
        ExAcquireResourceExclusiveLite(&Vcb->MainResource, TRUE);
        volumeLocked = TRUE;
        if (!Vcb->VolumeTx || IsFlagOn(Vcb->Flags, (VCB_DISMOUNT_PENDING | VCB_DEVICE_REMOVED))) {
            status = STATUS_VOLUME_DISMOUNTED; __leave;
        }
        ExAcquireResourceExclusiveLite(&Fcb->MainResource, TRUE);
        fileLocked = TRUE;
        if (!Ext4WritableInodeAllowed(Fcb->Inode) || Fcb->OpenHandleCount != 1 || IsFileDeleted(Fcb->Mcb)) __leave;
        if (Fcb->Inode->i_size > 0xffffffffULL * Vcb->BlockSize) { status = STATUS_FILE_CORRUPT_ERROR; __leave; }
        if (!TrimAllocation && !Overwrite && (ULONGLONG)Size == Fcb->Inode->i_size) { status = STATUS_SUCCESS; __leave; }
        if (Size >= 0x80000000LL && !(Vcb->SuperBlock->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_LARGE_FILE)) __leave;
        status = ValidateLeaf(Vcb, Fcb->Inode);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4PrepareWriteCaches(Fcb, &zero, 1);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxInit(&transaction, Vcb, 128);
        if (!NT_SUCCESS(status)) __leave;
        candidate = *Fcb->Inode;
        finalSize = Overwrite ? 0 : (TrimAllocation ? min((ULONGLONG)Size, candidate.i_size) : (ULONGLONG)Size);
        KeQuerySystemTime(&now);
        Ext2SetInodeTime(&now, &candidate.i_mtime, &candidate.i_mtime_extra);
        candidate.i_ctime = candidate.i_mtime;
        candidate.i_ctime_extra = candidate.i_mtime_extra;
        if (Overwrite) {
            status = Ext4StageTruncateTx(&transaction, &candidate, 0);
        } else if (TrimAllocation) {
            if (finalSize < candidate.i_size) {
                status = ZeroTail(&transaction, &candidate, finalSize);
                if (!NT_SUCCESS(status)) __leave;
            }
            status = ShrinkLeaf(&transaction, &candidate, ((ULONGLONG)Size + Vcb->BlockSize - 1) / Vcb->BlockSize);
        } else if ((ULONGLONG)Size < candidate.i_size) {
            status = Ext4StageTruncateTx(&transaction, &candidate, (ULONGLONG)Size);
        } else status = ZeroExtension(&transaction, &candidate, (ULONGLONG)Size);
        if (!NT_SUCCESS(status)) __leave;
        /* Extension leaves holes between the old and new EOF. Existing tail
         * bytes have been zeroed and every remaining hole reads as zero. */
        candidate.i_size = finalSize;
        if (TrimAllocation || Overwrite) {
            status = Ext4StagePreallocateTx(&transaction, &candidate, (ULONGLONG)Size);
            if (!NT_SUCCESS(status)) __leave;
        }
        status = Ext4MetaTxInode(&transaction, &candidate);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxCommit(&transaction, NULL, 0);
        if (!NT_SUCCESS(status)) __leave;
        *Fcb->Inode = candidate;
        Fcb->Header.FileSize.QuadPart = finalSize;
        Fcb->Header.ValidDataLength.QuadPart = finalSize;
        Fcb->Header.AllocationSize.QuadPart = ((ULONGLONG)((TrimAllocation || Overwrite) ? Size : finalSize) + Vcb->BlockSize - 1) & ~((ULONGLONG)Vcb->BlockSize - 1);
        Fcb->Mcb->LastWriteTime = Fcb->Mcb->ChangeTime = now;
        Ext2ClearAllExtents(&Fcb->Mcb->Extents);
        ClearFlag(Fcb->Mcb->Flags, MCB_ZONE_INITED);
        status = Ext4PublishWriteCaches(Fcb, file);
        if (!NT_SUCCESS(status)) { SetLongFlag(Vcb->Flags, VCB_DISMOUNT_PENDING); __leave; }
        SetFlag(((PEXT2_CCB)file->FsContext2)->Flags, CCB_LAST_WRITE_UPDATED);
        SetFlag(file->Flags, FO_FILE_MODIFIED | FO_FILE_SIZE_CHANGED);
        Ext2NotifyReportChange(IrpContext, Vcb, Fcb->Mcb,
            FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_ACTION_MODIFIED);
    } __finally {
        Ext4MetaTxDestroy(&transaction);
        if (fileLocked) ExReleaseResourceLite(&Fcb->MainResource);
        if (volumeLocked) ExReleaseResourceLite(&Vcb->MainResource);
    }
    return status;
}

NTSTATUS Ext4SetEndOfFileTx(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                          PEXT2_FCB Fcb, LONGLONG Size)
{
    return ResizeFile(IrpContext, Vcb, Fcb, Size, FALSE, FALSE);
}

NTSTATUS Ext4TrimAllocationTx(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                            PEXT2_FCB Fcb, LONGLONG Allocation)
{
    return ResizeFile(IrpContext, Vcb, Fcb, Allocation, TRUE, FALSE);
}

NTSTATUS Ext4OverwriteFileTx(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                            PEXT2_FCB Fcb, LONGLONG Allocation)
{
    return ResizeFile(IrpContext, Vcb, Fcb, Allocation, FALSE, TRUE);
}
