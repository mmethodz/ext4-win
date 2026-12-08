/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4meta_tx.h"
#include "ext4open.h"
#include "ext4inode_cache.h"
#include "ext4lab_super.h"

#define EXT4_META_TX_TAG 'mT4E'

struct _EXT4_META_ENTRY {
    PVOID Bcb;
    PVOID CachedBlock;
    UCHAR *Image;
    ULONGLONG Home;
};

NTSTATUS Ext4MetaTxInit(EXT4_META_TX *Tx, PEXT2_VCB Vcb, ULONG Capacity)
{
    if (!Tx) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(Tx, sizeof(*Tx));
    if (!Vcb || !Vcb->VolumeTx || !Capacity || !Vcb->BlockSize ||
        Capacity > MAXULONG_PTR / sizeof(*Tx->Entries) ||
        Capacity > MAXULONG_PTR / sizeof(*Tx->Rows))
        return STATUS_INVALID_PARAMETER;
    Tx->Vcb = Vcb;
    Ext4BeginInodeCacheWrite(Vcb);
    Tx->InodeCacheWrite = TRUE;
    Tx->Capacity = Capacity;
    Tx->Rows = Ext2AllocatePool(NonPagedPool, (SIZE_T)Capacity * sizeof(*Tx->Rows), EXT4_META_TX_TAG);
    Tx->Entries = Ext2AllocatePool(NonPagedPool, (SIZE_T)Capacity * sizeof(*Tx->Entries), EXT4_META_TX_TAG);
    if (!Tx->Rows || !Tx->Entries) {
        Ext4MetaTxDestroy(Tx);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(Tx->Entries, (SIZE_T)Capacity * sizeof(*Tx->Entries));
    return STATUS_SUCCESS;
}

NTSTATUS Ext4MetaTxBlock(EXT4_META_TX *Tx, ULONGLONG Home, PUCHAR *Image)
{
    ULONG i, bytes;
    LARGE_INTEGER offset;
    EXT4_META_ENTRY *entry;
    if (!Tx || !Image || !Tx->Vcb || Tx->Committed) return STATUS_INVALID_PARAMETER;
    *Image = NULL;
    if (!NT_SUCCESS(Tx->Status)) return Tx->Status;
    for (i = 0; i < Tx->Count; ++i) {
        if (Tx->Entries[i].Home == Home) {
            *Image = Tx->Entries[i].Image;
            return STATUS_SUCCESS;
        }
    }
    if (!Ext4VolumeHomeBlock(Tx->Vcb->VolumeTx, Home))
        return Tx->Status = STATUS_DISK_CORRUPT_ERROR;
    if (Tx->Count == Tx->Capacity) return Tx->Status = STATUS_LOG_FILE_FULL;
    bytes = Tx->Vcb->BlockSize;
    offset.QuadPart = Home * bytes;
    entry = &Tx->Entries[Tx->Count];
    entry->Home = Home;
    entry->Image = Ext2AllocatePool(NonPagedPool, bytes, EXT4_META_TX_TAG);
    if (!entry->Image) return Tx->Status = STATUS_INSUFFICIENT_RESOURCES;
    Tx->Rows[Tx->Count].Home = Home;
    Tx->Rows[Tx->Count].Image = entry->Image;
    ++Tx->Count;
    /* Count includes this entry before pinning so the caller's finally block
     * can release it even when Cache Manager raises an exception. */
    if (!CcPinRead(Tx->Vcb->Volume, &offset, bytes, PIN_WAIT,
                   &entry->Bcb, &entry->CachedBlock))
        return Tx->Status = STATUS_INSUFFICIENT_RESOURCES;
    Tx->Status = Ext4RawVolumeRead(Tx->Vcb, Home, entry->Image);
    if (!NT_SUCCESS(Tx->Status)) return Tx->Status;
    if (RtlCompareMemory(entry->CachedBlock, entry->Image, bytes) != bytes)
        return Tx->Status = STATUS_FILE_CORRUPT_ERROR;
    *Image = entry->Image;
    return STATUS_SUCCESS;
}

NTSTATUS Ext4MetaTxInode(EXT4_META_TX *Tx, struct inode *Candidate)
{
    LONGLONG offset;
    ULONG slot;
    UCHAR *image;
    struct ext4_inode *raw;
    struct inode original = {0};
    struct ext4_inode_info unused = {0};
    NTSTATUS status;
    if (!Tx || !Tx->Vcb || !Candidate || Candidate->i_sb != &Tx->Vcb->sb || !Candidate->i_ino)
        return STATUS_INVALID_PARAMETER;
    if (Candidate->i_ino == EXT2_ROOT_INO ? !S_ISDIR(Candidate->i_mode) :
        !Ext4UserInodeNumber(Tx->Vcb->SuperBlock, Candidate->i_ino))
        return Tx->Status = STATUS_ACCESS_DENIED;
    if (!Ext2GetInodeLba(Tx->Vcb, Candidate->i_ino, &offset) || offset < 0)
        return Tx->Status = STATUS_FILE_CORRUPT_ERROR;
    slot = (ULONG)((ULONGLONG)offset % Tx->Vcb->BlockSize);
    if (Tx->Vcb->InodeSize < EXT4_GOOD_OLD_INODE_SIZE ||
        Tx->Vcb->InodeSize > Tx->Vcb->BlockSize || slot % Tx->Vcb->InodeSize ||
        slot > Tx->Vcb->BlockSize - Tx->Vcb->InodeSize)
        return Tx->Status = STATUS_FILE_CORRUPT_ERROR;
    status = Ext4MetaTxBlock(Tx, (ULONGLONG)offset / Tx->Vcb->BlockSize, &image);
    if (!NT_SUCCESS(status)) return status;
    raw = (struct ext4_inode *)(image + slot);
    original.i_sb = &Tx->Vcb->sb;
    original.i_ino = Candidate->i_ino;
    original.i_generation = raw->i_generation;
    if ((Tx->Vcb->InodeSize > EXT4_GOOD_OLD_INODE_SIZE &&
         ((raw->i_extra_isize & 3) || raw->i_extra_isize > Tx->Vcb->InodeSize - EXT4_GOOD_OLD_INODE_SIZE)) ||
        raw->i_generation != Candidate->i_generation || raw->i_mode != Candidate->i_mode ||
        !raw->i_links_count || !ext4_inode_csum_verify(&original, raw, &unused) ||
        !Ext2EncodeInode(raw, Candidate))
        return Tx->Status = STATUS_FILE_CORRUPT_ERROR;
    return STATUS_SUCCESS;
}

NTSTATUS Ext4MetaTxCommit(EXT4_META_TX *Tx, const EXT4_TX_BLOCK *Data, ULONG DataCount)
{
    ULONG i;
    if (!Tx || !Tx->Vcb || Tx->Committed || !Tx->Count) return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(Tx->Status)) return Tx->Status;
#ifdef EXT4_LAB_512N_SUPER
    {
        const EXT2_SUPER_BLOCK *baseline = Ext4VolumeLabSuperBase(Tx->Vcb->VolumeTx);
        if (baseline) {
            /* Encode the immutable after-image BEFORE journal tag checksums,
             * checkpointing and clean-cache publication see it. Never silently
             * normalize a raw lower write after the journal already captured it. */
            for (i = 0; i < Tx->Count; ++i) {
                EXT4_META_ENTRY *entry = &Tx->Entries[i];
                ULONG offset = SUPER_BLOCK_OFFSET % Tx->Vcb->BlockSize;
                if (entry->Home != SUPER_BLOCK_OFFSET / Tx->Vcb->BlockSize) continue;
                if ((offset && RtlCompareMemory(entry->CachedBlock, entry->Image, offset) != offset) ||
                    (offset + sizeof(*baseline) < Tx->Vcb->BlockSize &&
                     RtlCompareMemory((UCHAR *)entry->CachedBlock + offset + sizeof(*baseline),
                        entry->Image + offset + sizeof(*baseline),
                        Tx->Vcb->BlockSize - offset - sizeof(*baseline)) !=
                        Tx->Vcb->BlockSize - offset - sizeof(*baseline)))
                    return Tx->Status = STATUS_NOT_SUPPORTED;
                Tx->Status = Ext4LabEncodeSuperTransition(baseline,
                    (EXT2_SUPER_BLOCK *)(entry->Image + offset));
                if (!NT_SUCCESS(Tx->Status)) return Tx->Status;
            }
        }
    }
#endif
    for (i = 1; i < Tx->Count; ++i) {
        ULONG j = i;
        EXT4_TX_BLOCK row = Tx->Rows[i];
        while (j && Tx->Rows[j - 1].Home > row.Home) {
            Tx->Rows[j] = Tx->Rows[j - 1];
            --j;
        }
        Tx->Rows[j] = row;
    }
    Tx->Status = Ext4VolumeCommit(Tx->Vcb->VolumeTx, Data, DataCount, Tx->Rows, Tx->Count);
    if (!NT_SUCCESS(Tx->Status)) return Tx->Status;
    for (i = 0; i < Tx->Count; ++i) {
        EXT4_META_ENTRY *entry = &Tx->Entries[i];
        RtlCopyMemory(entry->CachedBlock, entry->Image, Tx->Vcb->BlockSize);
        if (entry->Home == SUPER_BLOCK_OFFSET / Tx->Vcb->BlockSize)
            RtlCopyMemory(Tx->Vcb->SuperBlock, entry->Image + SUPER_BLOCK_OFFSET % Tx->Vcb->BlockSize,
                          sizeof(*Tx->Vcb->SuperBlock));
    }
    Tx->Committed = TRUE;
    return STATUS_SUCCESS;
}

VOID Ext4MetaTxDestroy(EXT4_META_TX *Tx)
{
    ULONG i;
    if (!Tx) return;
    for (i = 0; i < Tx->Count; ++i) {
        if (Tx->Entries[i].Bcb) CcUnpinData(Tx->Entries[i].Bcb);
        Ext2FreePool(Tx->Entries[i].Image, EXT4_META_TX_TAG);
    }
    if (Tx->Entries) Ext2FreePool(Tx->Entries, EXT4_META_TX_TAG);
    if (Tx->Rows) Ext2FreePool(Tx->Rows, EXT4_META_TX_TAG);
    if (Tx->InodeCacheWrite) Ext4EndInodeCacheWrite(Tx->Vcb);
    RtlZeroMemory(Tx, sizeof(*Tx));
}
