/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4growth_tx.h"
#include "ext4truncate_tx.h"

static BOOLEAN FreeBit(const UCHAR *Bitmap, ULONG Bit)
{
    return !(Bitmap[Bit >> 3] & (1u << (Bit & 7)));
}

static NTSTATUS ReadPrivateOrDisk(PEXT2_VCB Vcb, EXT4_META_TX *Transaction,
                                 ULONGLONG Home, PUCHAR Image)
{
    ULONG i;
    for (i = 0; i < Transaction->Count; ++i) {
        if (Transaction->Rows[i].Home == Home) {
            RtlCopyMemory(Image, Transaction->Rows[i].Image, Vcb->BlockSize);
            return STATUS_SUCCESS;
        }
    }
    return Ext4RawVolumeRead(Vcb, Home, Image);
}

NTSTATUS Ext4AllocateRun(PEXT2_VCB Vcb, EXT4_META_TX *Transaction, ULONG Wanted,
                        PULONGLONG Home, PULONG Count)
{
    ULONG group, bs = Vcb->BlockSize, perGroup = Vcb->SuperBlock->s_blocks_per_group;
    ULONG descBytes = Vcb->sbi.s_desc_size, perBlock = Vcb->sbi.s_desc_per_block;
    ULONGLONG total = ext3_blocks_count(Vcb->SuperBlock);
    UCHAR *scan = NULL, *bitmap = NULL;
    UCHAR *reserveImage;
    struct ext3_super_block *reserveSuper;
    ULONGLONG freeTotal, reserved;
    NTSTATUS status = STATUS_DISK_FULL;
    if (!Wanted || !Transaction || !Home || !Count || !Vcb->VolumeTx ||
        !perGroup || !perBlock || (Vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_META_BG))
        return STATUS_NOT_SUPPORTED;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Vcb->MainResource));
    status = Ext4MetaTxBlock(Transaction, SUPER_BLOCK_OFFSET / bs, &reserveImage);
    if (!NT_SUCCESS(status)) return status;
    reserveSuper = (struct ext3_super_block *)(reserveImage + SUPER_BLOCK_OFFSET % bs);
    freeTotal = ext3_free_blocks_count(reserveSuper);
    reserved = ext3_r_blocks_count(reserveSuper);
    if (freeTotal <= reserved) return STATUS_DISK_FULL;
    Wanted = (ULONG)min((ULONGLONG)Wanted, freeTotal - reserved);
    scan = Ext2AllocatePool(NonPagedPool, bs, 'gT4E');
    bitmap = Ext2AllocatePool(NonPagedPool, bs, 'gT4E');
    if (!scan || !bitmap) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    for (group = 0; group < Vcb->sbi.s_groups_count; ++group) {
        ULONGLONG descriptorHome = (ULONGLONG)Vcb->SuperBlock->s_first_data_block + 1 + group / perBlock;
        ULONGLONG first = (ULONGLONG)Vcb->SuperBlock->s_first_data_block + (ULONGLONG)group * perGroup;
        ULONGLONG bitmapHome;
        ULONG offset = (group % perBlock) * descBytes, bits, bit, run = 0, start = 0, free = 0;
        ULONG selected = 0, available = 0;
        struct ext4_group_desc *desc;
        struct buffer_head bh = {0};
        UCHAR *privateDesc, *privateBitmap, *privateSuper;
        struct ext3_super_block *super;
        status = ReadPrivateOrDisk(Vcb, Transaction, descriptorHome, scan);
        if (!NT_SUCCESS(status)) goto done;
        desc = (struct ext4_group_desc *)(scan + offset);
        if (!ext4_group_desc_csum_verify(&Vcb->sb, group, desc)) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
        if (!ext4_free_blks_count(&Vcb->sb, desc) || (desc->bg_flags & EXT4_BG_BLOCK_UNINIT)) continue;
        if (first >= total) { status = STATUS_DISK_CORRUPT_ERROR; goto done; }
        bits = (ULONG)min((ULONGLONG)perGroup, total - first);
        bitmapHome = ext4_block_bitmap(&Vcb->sb, desc);
        status = ReadPrivateOrDisk(Vcb, Transaction, bitmapHome, bitmap);
        if (!NT_SUCCESS(status)) goto done;
        bh.b_data = (char *)bitmap;
        if (!ext4_block_bitmap_csum_verify(&Vcb->sb, group, desc, &bh)) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
        for (bit = 0; bit < bits; ++bit) {
            if (FreeBit(bitmap, bit)) {
                if (!Ext4VolumeDataBlock(Vcb->VolumeTx, first + bit)) {
                    status = STATUS_DISK_CORRUPT_ERROR; goto done;
                }
                ++free;
                if (!run) start = bit;
                ++run;
                if (run > available) { available = min(run, Wanted); selected = start; }
            } else run = 0;
        }
        if (free != ext4_free_blks_count(&Vcb->sb, desc)) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
        if (!available) continue;
        status = Ext4MetaTxBlock(Transaction, descriptorHome, &privateDesc);
        if (!NT_SUCCESS(status)) goto done;
        desc = (struct ext4_group_desc *)(privateDesc + offset);
        status = Ext4MetaTxBlock(Transaction, bitmapHome, &privateBitmap);
        if (!NT_SUCCESS(status)) goto done;
        status = Ext4MetaTxBlock(Transaction, SUPER_BLOCK_OFFSET / bs, &privateSuper);
        if (!NT_SUCCESS(status)) goto done;
        super = (struct ext3_super_block *)(privateSuper + SUPER_BLOCK_OFFSET % bs);
        if (ext4_free_blks_count(&Vcb->sb, desc) < available || ext3_free_blocks_count(super) < available) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
        for (bit = selected; bit < selected + available; ++bit) {
            if (!FreeBit(privateBitmap, bit)) { status = STATUS_NOT_SUPPORTED; goto done; }
            privateBitmap[bit >> 3] |= (UCHAR)(1u << (bit & 7));
        }
        ext4_free_blks_set(&Vcb->sb, desc, ext4_free_blks_count(&Vcb->sb, desc) - available);
        bh.b_data = (char *)privateBitmap;
        ext4_block_bitmap_csum_set(&Vcb->sb, group, desc, &bh);
        ext4_group_desc_csum_set(&Vcb->sb, group, desc);
        ext3_free_blocks_count_set(super, ext3_free_blocks_count(super) - available);
        if (super->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
            ((EXT2_SUPER_BLOCK *)super)->s_checksum = ext4_superblock_csum((EXT2_SUPER_BLOCK *)super);
        *Home = first + selected;
        *Count = available;
        status = STATUS_SUCCESS;
        goto done;
    }
    status = STATUS_DISK_FULL;
done:
    if (bitmap) Ext2FreePool(bitmap, 'gT4E');
    if (scan) Ext2FreePool(scan, 'gT4E');
    return status;
}

NTSTATUS Ext4FreeRun(PEXT2_VCB Vcb, EXT4_META_TX *Transaction, ULONGLONG Home, ULONG Count)
{
    ULONG bs = Vcb->BlockSize, perGroup = Vcb->SuperBlock->s_blocks_per_group;
    ULONG perBlock = Vcb->sbi.s_desc_per_block, descriptorSize = Vcb->sbi.s_desc_size;
    ULONGLONG total = ext3_blocks_count(Vcb->SuperBlock);
    if (!Count || Home < Vcb->SuperBlock->s_first_data_block || Home >= total || Count > total - Home ||
        !Transaction || !Vcb->VolumeTx || !perBlock || !perGroup ||
        (Vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_META_BG)) return STATUS_INVALID_PARAMETER;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Vcb->MainResource));
    while (Count) {
        ULONGLONG relative = Home - Vcb->SuperBlock->s_first_data_block;
        ULONG group = (ULONG)(relative / perGroup), bit = (ULONG)(relative % perGroup), i;
        ULONG n = min(Count, perGroup - bit), actual = 0;
        ULONGLONG first = Home - bit;
        ULONG bits = (ULONG)min((ULONGLONG)perGroup, total - first);
        UCHAR *descriptorBlock, *bitmap, *superBlock;
        struct ext4_group_desc *desc;
        struct ext3_super_block *super;
        struct buffer_head bh = {0};
        NTSTATUS status = Ext4MetaTxBlock(Transaction,
            (ULONGLONG)Vcb->SuperBlock->s_first_data_block + 1 + group / perBlock, &descriptorBlock);
        if (!NT_SUCCESS(status)) return status;
        desc = (struct ext4_group_desc *)(descriptorBlock + (group % perBlock) * descriptorSize);
        if ((desc->bg_flags & EXT4_BG_BLOCK_UNINIT) || !ext4_group_desc_csum_verify(&Vcb->sb, group, desc))
            return STATUS_DISK_CORRUPT_ERROR;
        status = Ext4MetaTxBlock(Transaction, ext4_block_bitmap(&Vcb->sb, desc), &bitmap);
        if (!NT_SUCCESS(status)) return status;
        bh.b_data = (char *)bitmap;
        if (!ext4_block_bitmap_csum_verify(&Vcb->sb, group, desc, &bh)) return STATUS_DISK_CORRUPT_ERROR;
        for (i = 0; i < bits; ++i) if (FreeBit(bitmap, i)) ++actual;
        if (actual != ext4_free_blks_count(&Vcb->sb, desc) || actual > bits - n)
            return STATUS_DISK_CORRUPT_ERROR;
        for (i = 0; i < n; ++i) {
            if (FreeBit(bitmap, bit + i) || !Ext4VolumeDataBlock(Vcb->VolumeTx, Home + i))
                return STATUS_DISK_CORRUPT_ERROR;
        }
        status = Ext4MetaTxBlock(Transaction, SUPER_BLOCK_OFFSET / bs, &superBlock);
        if (!NT_SUCCESS(status)) return status;
        super = (struct ext3_super_block *)(superBlock + SUPER_BLOCK_OFFSET % bs);
        if (ext3_free_blocks_count(super) > total - n) return STATUS_DISK_CORRUPT_ERROR;
        for (i = 0; i < n; ++i) bitmap[(bit + i) >> 3] &= (UCHAR)~(1u << ((bit + i) & 7));
        ext4_free_blks_set(&Vcb->sb, desc, actual + n);
        ext4_block_bitmap_csum_set(&Vcb->sb, group, desc, &bh);
        ext4_group_desc_csum_set(&Vcb->sb, group, desc);
        ext3_free_blocks_count_set(super, ext3_free_blocks_count(super) + n);
        if (super->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
            ((EXT2_SUPER_BLOCK *)super)->s_checksum = ext4_superblock_csum((EXT2_SUPER_BLOCK *)super);
        Home += n;
        Count -= n;
    }
    return STATUS_SUCCESS;
}

typedef struct _EXT4_LEAF_RUN {
    ULONGLONG Home;
    ULONG Logical, Count;
    BOOLEAN Unwritten;
} EXT4_LEAF_RUN;

static NTSTATUS ReadLeaf(struct inode *Inode, EXT4_LEAF_RUN *Runs, PULONG Count)
{
    EXT4_EXTENT_HEADER *header = get_ext4_header(Inode);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    ULONG i;
    ULONGLONG end = 0;
    if (!(Inode->i_flags & EXT4_EXTENTS_FL) || header->eh_magic != EXT4_EXT_MAGIC ||
        header->eh_depth || header->eh_max != 4 || header->eh_entries > 4) return STATUS_NOT_SUPPORTED;
    *Count = header->eh_entries;
    for (i = 0; i < *Count; ++i) {
        Runs[i].Logical = extents[i].ee_block;
        Runs[i].Unwritten = extents[i].ee_len > 32768;
        Runs[i].Count = extents[i].ee_len - (Runs[i].Unwritten ? 32768 : 0);
        Runs[i].Home = ((ULONGLONG)extents[i].ee_start_hi << 32) | extents[i].ee_start_lo;
        if (!Runs[i].Count || !Runs[i].Home || Runs[i].Logical < end) return STATUS_FILE_CORRUPT_ERROR;
        end = (ULONGLONG)Runs[i].Logical + Runs[i].Count;
        if (end > 0x100000000ULL) return STATUS_FILE_CORRUPT_ERROR;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ReplaceLeaf(struct inode *Inode, ULONG Logical, ULONG Count, ULONGLONG Home,
                            BOOLEAN Unwritten)
{
    EXT4_LEAF_RUN old[4], changed[7], inserted = {Home, Logical, Count, Unwritten};
    ULONG n, used = 0, i, j;
    ULONGLONG end = (ULONGLONG)Logical + Count;
    EXT4_EXTENT_HEADER *header = get_ext4_header(Inode);
    EXT4_EXTENT *extents = (EXT4_EXTENT *)(header + 1);
    NTSTATUS status = ReadLeaf(Inode, old, &n);
    if (!NT_SUCCESS(status) || !Count || Count > (Unwritten ? 32767u : 32768u) || end > 0x100000000ULL)
        return STATUS_NOT_SUPPORTED;
    for (i = 0; i < n; ++i) {
        ULONGLONG oldEnd = (ULONGLONG)old[i].Logical + old[i].Count;
        if (oldEnd <= Logical || old[i].Logical >= end) changed[used++] = old[i];
        else {
            if (old[i].Logical < Logical) {
                changed[used] = old[i];
                changed[used++].Count = Logical - old[i].Logical;
            }
            if (oldEnd > end) {
                changed[used] = old[i];
                changed[used].Logical = (ULONG)end;
                changed[used].Home += end - old[i].Logical;
                changed[used++].Count = (ULONG)(oldEnd - end);
            }
        }
    }
    changed[used++] = inserted;
    for (i = 1; i < used; ++i) {
        EXT4_LEAF_RUN row = changed[i];
        j = i;
        while (j && changed[j - 1].Logical > row.Logical) { changed[j] = changed[j - 1]; --j; }
        changed[j] = row;
    }
    n = 0;
    for (i = 0; i < used; ++i) {
        EXT4_LEAF_RUN *previous = n ? &changed[n - 1] : NULL;
        if (previous && previous->Unwritten == changed[i].Unwritten &&
            (ULONGLONG)previous->Logical + previous->Count == changed[i].Logical &&
            previous->Home + previous->Count == changed[i].Home &&
            previous->Count + changed[i].Count <= (previous->Unwritten ? 32767u : 32768u))
            previous->Count += changed[i].Count;
        else changed[n++] = changed[i];
    }
    if (n > 4) return STATUS_NOT_SUPPORTED;
    RtlZeroMemory(extents, sizeof(Inode->i_block) - sizeof(*header));
    header->eh_entries = (USHORT)n;
    for (i = 0; i < n; ++i) {
        extents[i].ee_block = changed[i].Logical;
        extents[i].ee_len = (USHORT)(changed[i].Count + (changed[i].Unwritten ? 32768 : 0));
        extents[i].ee_start_lo = (ULONG)changed[i].Home;
        extents[i].ee_start_hi = (USHORT)(changed[i].Home >> 32);
    }
    return STATUS_SUCCESS;
}

NTSTATUS Ext4InsertInitializedExtent(struct inode *Candidate, ULONG Logical, ULONG Count, ULONGLONG Home)
{
    EXT4_LEAF_RUN runs[4];
    ULONG i, used;
    ULONGLONG end = (ULONGLONG)Logical + Count, blocks;
    NTSTATUS status;
    if (!Candidate || !Candidate->i_sb || !Count || Count > 32768 || end > 0x100000000ULL)
        return STATUS_INVALID_PARAMETER;
    blocks = ext3_blocks_count(EXT4_SB(Candidate->i_sb)->s_es);
    if (!Home || Home >= blocks || Count > blocks - Home) return STATUS_DISK_CORRUPT_ERROR;
    status = ReadLeaf(Candidate, runs, &used);
    if (!NT_SUCCESS(status)) return status;
    for (i = 0; i < used; ++i)
        if (runs[i].Logical < end && (ULONGLONG)runs[i].Logical + runs[i].Count > Logical)
            return STATUS_DISK_CORRUPT_ERROR;
    return ReplaceLeaf(Candidate, Logical, Count, Home, FALSE);
}

NTSTATUS Ext4StagePreallocateTx(EXT4_META_TX *Transaction, struct inode *Candidate, ULONGLONG Allocation)
{
    PEXT2_VCB Vcb = Transaction->Vcb;
    ULONGLONG needed = (Allocation + Vcb->BlockSize - 1) / Vcb->BlockSize, logical = 0;
    NTSTATUS status;
    if (Allocation < Candidate->i_size || Allocation > MAXLONGLONG || needed > 0x100000000ULL)
        return STATUS_INVALID_PARAMETER;
    while (logical < needed) {
        EXT4_LEAF_RUN runs[4];
        ULONG n, r, span = (ULONG)min(needed - logical, 32767ULL), got;
        ULONGLONG home;
        BOOLEAN mapped = FALSE;
        status = ReadLeaf(Candidate, runs, &n);
        if (!NT_SUCCESS(status)) return status;
        for (r = 0; r < n; ++r) {
            ULONGLONG end = (ULONGLONG)runs[r].Logical + runs[r].Count;
            if (logical >= runs[r].Logical && logical < end) {
                logical = min(end, needed);
                mapped = TRUE;
                break;
            }
            if (runs[r].Logical > logical) span = min(span, (ULONG)(runs[r].Logical - logical));
        }
        if (mapped) continue;
        status = Ext4AllocateRun(Vcb, Transaction, span, &home, &got);
        if (!NT_SUCCESS(status)) return status;
        status = ReplaceLeaf(Candidate, (ULONG)logical, got, home, TRUE);
        if (!NT_SUCCESS(status)) return status;
        Candidate->i_blocks += (ULONGLONG)got * (Vcb->BlockSize / 512);
        logical += got;
    }
    return STATUS_SUCCESS;
}

NTSTATUS Ext4PreallocateFileTx(PEXT2_VCB Vcb, struct inode *Candidate, ULONGLONG Allocation)
{
    EXT4_META_TX transaction = {0};
    NTSTATUS status;
    __try {
        status = Ext4MetaTxInit(&transaction, Vcb, 16);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4StagePreallocateTx(&transaction, Candidate, Allocation);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxInode(&transaction, Candidate);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxCommit(&transaction, NULL, 0);
    } __finally { Ext4MetaTxDestroy(&transaction); }
    return status;
}

NTSTATUS Ext4CommitGrowingWrite(PEXT2_VCB Vcb, struct inode *Candidate,
        ULONGLONG Offset, ULONG Length, const UCHAR *Buffer, ULONGLONG OriginalSize)
{
    EXT4_META_TX transaction = {0};
    EXT4_TX_BLOCK *data = NULL;
    UCHAR *images = NULL, *fresh = NULL;
    ULONG bs = Vcb->BlockSize, first = (ULONG)(Offset / bs), count, i;
    ULONGLONG end = Offset + Length;
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (!Length || !Buffer || Offset / bs > MAXULONG || (end - 1) / bs > MAXULONG) return STATUS_NOT_SUPPORTED;
    count = (ULONG)((end - 1) / bs - first + 1);
    __try {
        status = Ext4MetaTxInit(&transaction, Vcb, 128);
        if (!NT_SUCCESS(status)) __leave;
        if (Offset > OriginalSize && Offset / bs > OriginalSize / bs) {
            status = Ext4StageZeroRangeTx(&transaction, Candidate, OriginalSize, (Offset / bs) * bs);
            if (!NT_SUCCESS(status)) __leave;
        }
        data = Ext2AllocatePool(NonPagedPool, count * sizeof(*data), 'gT4E');
        images = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * bs, 'gT4E');
        fresh = Ext2AllocatePool(NonPagedPool, count, 'gT4E');
        if (!data || !images || !fresh) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        RtlZeroMemory(fresh, count);
        for (i = 0; i < count; ++i) {
            EXT4_LEAF_RUN runs[4];
            ULONG n, r, logical = first + i, span = count - i, got = 0;
            ULONGLONG home = 0, blockStart = (ULONGLONG)logical * bs;
            ULONGLONG from = max(Offset, blockStart), to = min(end, blockStart + bs);
            status = ReadLeaf(Candidate, runs, &n);
            if (!NT_SUCCESS(status)) __leave;
            for (r = 0; r < n; ++r) {
                if (logical >= runs[r].Logical && (ULONGLONG)logical < (ULONGLONG)runs[r].Logical + runs[r].Count) {
                    home = runs[r].Home + logical - runs[r].Logical;
                    if (runs[r].Unwritten) {
                        got = min(span, runs[r].Count - (logical - runs[r].Logical));
                        status = ReplaceLeaf(Candidate, logical, got, home, FALSE);
                        if (!NT_SUCCESS(status)) __leave;
                        RtlFillMemory(fresh + i, got, 1);
                    }
                    break;
                }
                if (runs[r].Logical > logical) span = min(span, runs[r].Logical - logical);
            }
            if (!home) {
                status = Ext4AllocateRun(Vcb, &transaction, span, &home, &got);
                if (!NT_SUCCESS(status)) __leave;
                status = ReplaceLeaf(Candidate, logical, got, home, FALSE);
                if (!NT_SUCCESS(status)) __leave;
                Candidate->i_blocks += (ULONGLONG)got * (bs / 512);
                RtlFillMemory(fresh + i, got, 1);
            }
            if (!Ext4VolumeDataBlock(Vcb->VolumeTx, home)) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            data[i].Home = home;
            data[i].Image = images + (SIZE_T)i * bs;
            if (to - from != bs) {
                if (fresh[i]) RtlZeroMemory((UCHAR *)data[i].Image, bs);
                else {
                    status = Ext4ReadVolumeBlock(Vcb->VolumeTx, home, (UCHAR *)data[i].Image);
                    if (!NT_SUCCESS(status)) __leave;
                }
            }
            if (Offset > OriginalSize && blockStart < Offset && blockStart + bs > OriginalSize) {
                ULONG zeroFrom = (ULONG)(max(OriginalSize, blockStart) - blockStart);
                ULONG zeroTo = (ULONG)(min(Offset, blockStart + bs) - blockStart);
                RtlZeroMemory((UCHAR *)data[i].Image + zeroFrom, zeroTo - zeroFrom);
            }
            RtlCopyMemory((UCHAR *)data[i].Image + (from - blockStart), Buffer + (from - Offset),
                          (SIZE_T)(to - from));
        }
        status = Ext4MetaTxInode(&transaction, Candidate);
        if (!NT_SUCCESS(status)) __leave;
        for (i = 1; i < count; ++i) {
            ULONG j = i;
            EXT4_TX_BLOCK row = data[i];
            while (j && data[j - 1].Home > row.Home) { data[j] = data[j - 1]; --j; }
            data[j] = row;
        }
        status = Ext4MetaTxCommit(&transaction, data, count);
    } __finally {
        Ext4MetaTxDestroy(&transaction);
        if (fresh) Ext2FreePool(fresh, 'gT4E');
        if (images) Ext2FreePool(images, 'gT4E');
        if (data) Ext2FreePool(data, 'gT4E');
    }
    return status;
}
