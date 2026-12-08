/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4orphancheck.h"

#define EXT4_ORPHAN_CHECK_TAG 'oT4E'

static NTSTATUS CheckAllocated(PEXT2_VCB Vcb, ULONG Number, BOOLEAN Inode, UCHAR *Image)
{
    ULONG group, index;
    struct ext4_group_desc *desc;
    struct buffer_head bitmap = {0};
    NTSTATUS status;
    ULONGLONG home;
    if (Inode) {
        if (!Number || Number > Vcb->SuperBlock->s_inodes_count) return STATUS_DISK_CORRUPT_ERROR;
        group = (Number - 1) / Vcb->SuperBlock->s_inodes_per_group;
        index = (Number - 1) % Vcb->SuperBlock->s_inodes_per_group;
    } else {
        if (Number < Vcb->SuperBlock->s_first_data_block) return STATUS_DISK_CORRUPT_ERROR;
        group = (Number - Vcb->SuperBlock->s_first_data_block) / Vcb->SuperBlock->s_blocks_per_group;
        index = (Number - Vcb->SuperBlock->s_first_data_block) % Vcb->SuperBlock->s_blocks_per_group;
    }
    if (group >= Vcb->sbi.s_groups_count || index >= Vcb->BlockSize * 8) return STATUS_DISK_CORRUPT_ERROR;
    desc = ext4_get_group_desc(&Vcb->sb, group, NULL);
    if (!desc || !ext4_group_desc_csum_verify(&Vcb->sb, group, desc)) return STATUS_DISK_CORRUPT_ERROR;
    if (desc->bg_flags & (Inode ? EXT4_BG_INODE_UNINIT : EXT4_BG_BLOCK_UNINIT)) return STATUS_DISK_CORRUPT_ERROR;
    home = Inode ? ext4_inode_bitmap(&Vcb->sb, desc) : ext4_block_bitmap(&Vcb->sb, desc);
    status = Ext4RawVolumeRead(Vcb, home, Image);
    if (!NT_SUCCESS(status)) return status;
    bitmap.b_data = (char *)Image;
    if (Inode ? !ext4_inode_bitmap_csum_verify(&Vcb->sb, group, desc, &bitmap,
                                                Vcb->SuperBlock->s_inodes_per_group / 8) :
                !ext4_block_bitmap_csum_verify(&Vcb->sb, group, desc, &bitmap))
        return STATUS_DISK_CORRUPT_ERROR;
    return (Image[index / 8] & (1u << (index % 8))) ? STATUS_SUCCESS : STATUS_DISK_CORRUPT_ERROR;
}

NTSTATUS Ext4CheckEmptyOrphanFile(PEXT2_VCB Vcb, ULONG **Blocks, ULONG *Count)
{
    ULONG ino, blocks, i, j, cursor = 0;
    struct inode node = {0};
    struct ext4_extent_header *header;
    struct ext4_extent *extents;
    ULONG *map = NULL;
    UCHAR *image = NULL;
    NTSTATUS status = STATUS_DISK_CORRUPT_ERROR;
    ULONGLONG total;
    if (!Vcb || !Blocks || !Count) return STATUS_INVALID_PARAMETER;
    *Blocks = NULL; *Count = 0;
    if (!(Vcb->SuperBlock->s_feature_compat & EXT4_FEATURE_COMPAT_ORPHAN_FILE)) return STATUS_SUCCESS;
    if (Vcb->SuperBlock->s_last_orphan ||
        (Vcb->SuperBlock->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT)) return STATUS_VOLUME_DIRTY;
    ino = Ext4OrphanFileInode(Vcb->SuperBlock);
    if (ino < Vcb->SuperBlock->s_first_ino || ino == Vcb->SuperBlock->s_journal_inum) return status;
    image = Ext2AllocatePool(NonPagedPool, Vcb->BlockSize, EXT4_ORPHAN_CHECK_TAG);
    if (!image) return STATUS_INSUFFICIENT_RESOURCES;
    __try {
        status = CheckAllocated(Vcb, ino, TRUE, image);
        if (!NT_SUCCESS(status)) __leave;
        node.i_sb = &Vcb->sb; node.i_ino = ino;
        if (!Ext2LoadInode(Vcb, &node) || !S_ISREG(node.i_mode) || node.i_nlink != 1 ||
            !node.i_size || node.i_size % Vcb->BlockSize || !(node.i_flags & EXT4_EXTENTS_FL)) {
            status = STATUS_DISK_CORRUPT_ERROR; __leave;
        }
        if (node.i_size > max(512ULL * Vcb->BlockSize, 2ULL * 1024 * 1024)) {
            status = STATUS_NOT_SUPPORTED; __leave;
        }
        blocks = (ULONG)(node.i_size / Vcb->BlockSize);
        total = ext3_blocks_count(Vcb->SuperBlock);
        header = (struct ext4_extent_header *)node.i_block;
        extents = (struct ext4_extent *)(header + 1);
        if (header->eh_magic != EXT4_EXT_MAGIC || header->eh_depth || header->eh_max != 4 ||
            !header->eh_entries || header->eh_entries > 4) {
            status = STATUS_NOT_SUPPORTED; __leave;
        }
        map = Ext2AllocatePool(NonPagedPool, (SIZE_T)blocks * sizeof(*map), EXT4_ORPHAN_CHECK_TAG);
        if (!map) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        for (i = 0; i < header->eh_entries; ++i) {
            ULONGLONG first = ((ULONGLONG)extents[i].ee_start_hi << 32) | extents[i].ee_start_lo;
            ULONG length = extents[i].ee_len;
            if (!length || length > 32768 || extents[i].ee_block != cursor || length > blocks - cursor ||
                !first || first >= total || length > total - first || first + length - 1 > MAXULONG) {
                status = STATUS_DISK_CORRUPT_ERROR; __leave;
            }
            for (j = 0; j < length; ++j) map[cursor++] = (ULONG)first + j;
        }
        if (cursor != blocks) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        for (i = 0; i < blocks; ++i) {
            status = CheckAllocated(Vcb, map[i], FALSE, image);
            if (!NT_SUCCESS(status)) __leave;
            status = Ext4RawVolumeRead(Vcb, map[i], image);
            if (!NT_SUCCESS(status)) __leave;
            status = Ext4CheckOrphanBlock(Vcb->SuperBlock, ino, node.i_generation, map[i], image, Vcb->BlockSize);
            if (!NT_SUCCESS(status)) __leave;
        }
        for (i = 1; i < blocks; ++i) {
            ULONG value = map[i];
            j = i;
            while (j && map[j - 1] > value) { map[j] = map[j - 1]; --j; }
            map[j] = value;
        }
        for (i = 1; i < blocks; ++i)
            if (map[i] == map[i - 1]) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        *Blocks = map; *Count = blocks; map = NULL;
        status = STATUS_SUCCESS;
    } __finally {
        if (map) Ext2FreePool(map, EXT4_ORPHAN_CHECK_TAG);
        Ext2FreePool(image, EXT4_ORPHAN_CHECK_TAG);
    }
    return status;
}

VOID Ext4FreeOrphanCheckBlocks(ULONG *Blocks)
{
    if (Blocks) Ext2FreePool(Blocks, EXT4_ORPHAN_CHECK_TAG);
}
