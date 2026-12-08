/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4inode_tx.h"
#include "ext4volume_tx.h"
#include "ext4inode_cache.h"

NTSTATUS Ext4PrepareInodeBlock(PEXT2_VCB Vcb, struct inode *candidate,
        PUCHAR image, EXT4_INODE_UPDATE *update)
{
    LONGLONG inodeOffset;
    LARGE_INTEGER blockOffset;
    ULONG slot;
    struct ext4_inode *raw;
    struct inode original = {0};
    struct ext4_inode_info unused = {0};
    NTSTATUS status;

    if (!Vcb || !candidate || !image || !update || candidate->i_sb != &Vcb->sb ||
        !candidate->i_ino || !Vcb->BlockSize)
        return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(update, sizeof(*update));
    if (!Ext2GetInodeLba(Vcb, (ULONG)candidate->i_ino, &inodeOffset) || inodeOffset < 0)
        return STATUS_FILE_CORRUPT_ERROR;
    slot = (ULONG)((ULONGLONG)inodeOffset % Vcb->BlockSize);
    if (Vcb->InodeSize < EXT4_GOOD_OLD_INODE_SIZE || Vcb->InodeSize > Vcb->BlockSize ||
        slot % Vcb->InodeSize || slot > Vcb->BlockSize - Vcb->InodeSize)
        return STATUS_FILE_CORRUPT_ERROR;
    update->Home = (ULONGLONG)inodeOffset / Vcb->BlockSize;
    blockOffset.QuadPart = inodeOffset - slot;
    update->Bytes = Vcb->BlockSize;

    /* Load and pin the clean metadata cache before the durable operation. The
     * driver owns the filesystem exclusively while the transaction lock is held. */
    if (!CcPinRead(Vcb->Volume, &blockOffset, update->Bytes, PIN_WAIT,
                    &update->Bcb, &update->CachedBlock)) {
        RtlZeroMemory(update, sizeof(*update));
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Ext4BeginInodeCacheWrite(Vcb);
    update->CacheWriteVcb = Vcb;
    status = Ext4RawVolumeRead(Vcb, update->Home, image);
    if (!NT_SUCCESS(status)) goto failed;
    if (RtlCompareMemory(update->CachedBlock, image, update->Bytes) != update->Bytes) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto failed;
    }
    raw = (struct ext4_inode *)(image + slot);
    original.i_sb = &Vcb->sb;
    original.i_ino = candidate->i_ino;
    original.i_generation = raw->i_generation;
    if ((Vcb->InodeSize > EXT4_GOOD_OLD_INODE_SIZE &&
         ((raw->i_extra_isize & 3) ||
          raw->i_extra_isize > Vcb->InodeSize - EXT4_GOOD_OLD_INODE_SIZE)) ||
        !ext4_inode_csum_verify(&original, raw, &unused) ||
        raw->i_generation != candidate->i_generation || raw->i_mode != candidate->i_mode ||
        !raw->i_links_count) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto failed;
    }
    if (!Ext2EncodeInode(raw, candidate)) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto failed;
    }
    return STATUS_SUCCESS;

failed:
    Ext4ReleaseInodeBlock(update, NULL);
    return status;
}

VOID Ext4ReleaseInodeBlock(EXT4_INODE_UPDATE *update, const UCHAR *committedImage)
{
    if (!update) return;
    if (update->Bcb && committedImage)
        RtlCopyMemory(update->CachedBlock, committedImage, update->Bytes);
    if (update->Bcb) CcUnpinData(update->Bcb);
    if (update->CacheWriteVcb) Ext4EndInodeCacheWrite(update->CacheWriteVcb);
    RtlZeroMemory(update, sizeof(*update));
}
