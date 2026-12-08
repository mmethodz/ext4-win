/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4orphancheck.h"
#include "ext4atomic_io.h"
#include <ntddscsi.h>
#include "ext4barrier_status.h"

NTSTATUS Ext4CheckOrphanBlock(const EXT2_SUPER_BLOCK *Sb, ULONG Inode, ULONG Generation,
        ULONGLONG PhysicalBlock, const UCHAR *Image, ULONG Bytes)
{
    ULONG seed, checksum, i;
    if (!Sb || !Image || !Inode || Sb->s_log_block_size > 2 ||
        (Bytes != 1024 && Bytes != 2048 && Bytes != 4096) ||
        Bytes != (1024UL << Sb->s_log_block_size)) return STATUS_INVALID_PARAMETER;
    if (*(UNALIGNED const ULONG *)(Image + Bytes - 8) != 0x0b10ca04)
        return STATUS_DISK_CORRUPT_ERROR;
    if (Sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) {
        seed = (Sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED) ? Sb->s_checksum_seed :
               crc32c(~0u, Sb->s_uuid, sizeof(Sb->s_uuid));
        seed = crc32c(seed, (const UCHAR *)&Inode, sizeof(Inode));
        seed = crc32c(seed, (const UCHAR *)&Generation, sizeof(Generation));
        checksum = crc32c(seed, (const UCHAR *)&PhysicalBlock, sizeof(PhysicalBlock));
        checksum = crc32c(checksum, Image, Bytes - 8);
        if (checksum != *(UNALIGNED const ULONG *)(Image + Bytes - 4)) return STATUS_DISK_CORRUPT_ERROR;
    }
    for (i = 0; i < Bytes - 8; i += sizeof(ULONG))
        if (*(UNALIGNED const ULONG *)(Image + i)) return STATUS_VOLUME_DIRTY;
    return STATUS_SUCCESS;
}

/* Disk-format eligibility. A writable mount also checks storage geometry,
 * the live journal and orphan state before accepting native transactions. */
static BOOLEAN Ext4WritableFormat(const EXT2_SUPER_BLOCK *sb)
{
    const ULONG compatible = EXT4_FEATURE_COMPAT_HAS_JOURNAL | EXT4_FEATURE_COMPAT_EXT_ATTR |
        EXT4_FEATURE_COMPAT_RESIZE_INODE | EXT4_FEATURE_COMPAT_DIR_INDEX | EXT4_FEATURE_COMPAT_ORPHAN_FILE;
    const ULONG incompatible = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS |
        EXT4_FEATURE_INCOMPAT_64BIT | EXT4_FEATURE_INCOMPAT_FLEX_BG | EXT4_FEATURE_INCOMPAT_CSUM_SEED;
    const ULONG readOnlyCompatible = EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER | EXT4_FEATURE_RO_COMPAT_LARGE_FILE |
        EXT4_FEATURE_RO_COMPAT_HUGE_FILE | EXT4_FEATURE_RO_COMPAT_DIR_NLINK |
        EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE | EXT4_FEATURE_RO_COMPAT_METADATA_CSUM |
        EXT4_FEATURE_RO_COMPAT_GDT_CSUM;
    return (sb->s_feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) &&
           (sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS) &&
           /* These are alternative descriptor checksum formats. A stored
            * metadata seed is defined only with metadata_csum. */
           (sb->s_feature_ro_compat & (EXT4_FEATURE_RO_COMPAT_GDT_CSUM |
               EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)) !=
               (EXT4_FEATURE_RO_COMPAT_GDT_CSUM | EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) &&
           (!(sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED) ||
               (sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)) &&
           /* Native legacy-checksum mutations cover the standard 32/64-byte
            * descriptors. Leave larger descriptor formats read-only. */
           (!(sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_GDT_CSUM) ||
               !(sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) ||
               sb->s_desc_size == EXT4_MIN_DESC_SIZE_64BIT) &&
           !(sb->s_feature_compat & ~compatible) &&
           !(sb->s_feature_incompat & ~incompatible) &&
           !(sb->s_feature_ro_compat & ~readOnlyCompatible);
}

NTSTATUS Ext4SetRecoveryFlag(PEXT2_SUPER_BLOCK sb, BOOLEAN needed)
{
    if (!sb || sb->s_magic != EXT2_SUPER_MAGIC || !ext4_superblock_csum_verify(sb) ||
        !(sb->s_state & EXT4_VALID_FS) || (sb->s_state & EXT4_ERROR_FS))
        return STATUS_DISK_CORRUPT_ERROR;
    if (sb->s_creator_os != EXT4_OS_LINUX || !(sb->s_feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) ||
        !sb->s_journal_inum || sb->s_journal_dev) return STATUS_NOT_SUPPORTED;
    if (sb->s_last_orphan || (sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT))
        return STATUS_VOLUME_DIRTY;
    if (needed) sb->s_feature_incompat |= EXT4_FEATURE_INCOMPAT_RECOVER;
    else sb->s_feature_incompat &= ~EXT4_FEATURE_INCOMPAT_RECOVER;
    if (sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
        sb->s_checksum = ext4_superblock_csum(sb);
    return STATUS_SUCCESS;
}

/* Called before trusting disk geometry, allocating a cache map or replaying a journal. */
NTSTATUS
Ext2CheckMount(PEXT2_SUPER_BLOCK sb, ULONG sectorBytes, LONGLONG partitionBytes,
               PEXT2_MOUNT_GEOMETRY result)
{
    EXT2_MOUNT_GEOMETRY geometry = {0};
    ULONGLONG blocks, groups;
    ULONG inodesPerBlock;

    C_ASSERT(sizeof(EXT2_SUPER_BLOCK) == SUPER_BLOCK_SIZE);
    C_ASSERT(FIELD_OFFSET(EXT2_SUPER_BLOCK, s_checksum) == 1020);
    if (sb->s_magic != EXT2_SUPER_MAGIC)
        return STATUS_UNRECOGNIZED_VOLUME;
    if (!ext4_superblock_csum_verify(sb))
        return STATUS_DISK_CORRUPT_ERROR;
    if (!(sb->s_state & EXT4_VALID_FS) || (sb->s_state & EXT4_ERROR_FS) ||
        (sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) || sb->s_last_orphan ||
        (sb->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT))
        return STATUS_DISK_CORRUPT_ERROR;

    if ((sb->s_feature_compat & EXT4_FEATURE_COMPAT_ORPHAN_FILE) &&
        (Ext4OrphanFileInode(sb) < sb->s_first_ino || Ext4OrphanFileInode(sb) > sb->s_inodes_count ||
         Ext4OrphanFileInode(sb) == sb->s_journal_inum)) return STATUS_DISK_CORRUPT_ERROR;

    if ((sb->s_feature_incompat & ~EXT4_FEATURE_INCOMPAT_SUPP) ||
        (sb->s_feature_ro_compat & (EXT4_FEATURE_RO_COMPAT_BIGALLOC | EXT4_FEATURE_RO_COMPAT_VERITY)) ||
        sb->s_creator_os != EXT4_OS_LINUX || sb->s_rev_level > EXT4_DYNAMIC_REV || sb->s_journal_dev ||
        ((sb->s_feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) && !sb->s_journal_inum))
        return STATUS_UNRECOGNIZED_VOLUME;

    if (sb->s_log_block_size > 6 || !sectorBytes || (sectorBytes & (sectorBytes - 1)))
        return STATUS_DISK_CORRUPT_ERROR;
    geometry.BlockSize = EXT2_MIN_BLOCK_SIZE << sb->s_log_block_size;
    if (geometry.BlockSize > PAGE_SIZE) return STATUS_UNRECOGNIZED_VOLUME;
    if (geometry.BlockSize < sectorBytes)
        return STATUS_UNRECOGNIZED_VOLUME;
    if (sb->s_first_data_block != (ULONG)(geometry.BlockSize == EXT2_MIN_BLOCK_SIZE) ||
        !sb->s_blocks_per_group || sb->s_blocks_per_group > geometry.BlockSize * 8 ||
        sb->s_log_cluster_size != sb->s_log_block_size ||
        sb->s_clusters_per_group != sb->s_blocks_per_group)
        return STATUS_DISK_CORRUPT_ERROR;

    geometry.InodeSize = sb->s_rev_level ? sb->s_inode_size : EXT2_GOOD_OLD_INODE_SIZE;
    geometry.DescriptorSize = (sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) ?
                              sb->s_desc_size : EXT4_MIN_DESC_SIZE;
    if (geometry.InodeSize < EXT2_GOOD_OLD_INODE_SIZE || geometry.InodeSize > geometry.BlockSize ||
        (geometry.InodeSize & (geometry.InodeSize - 1)) ||
        geometry.DescriptorSize > geometry.BlockSize ||
        (geometry.DescriptorSize & (geometry.DescriptorSize - 1)) ||
        ((sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) &&
         geometry.DescriptorSize < EXT4_MIN_DESC_SIZE_64BIT))
        return STATUS_DISK_CORRUPT_ERROR;

    blocks = ext3_blocks_count(sb);
    if (partitionBytes <= 0 || blocks <= sb->s_first_data_block ||
        blocks > (ULONGLONG)partitionBytes / geometry.BlockSize)
        return STATUS_DISK_CORRUPT_ERROR;
    /* The block allocator and extent-map interface still take ULONG block numbers. */
    if (blocks > MAXULONG)
        return STATUS_UNRECOGNIZED_VOLUME;
    groups = 1 + (blocks - sb->s_first_data_block - 1) / sb->s_blocks_per_group;
    inodesPerBlock = geometry.BlockSize / geometry.InodeSize;
    if (sb->s_inodes_per_group == 0 || sb->s_inodes_per_group > geometry.BlockSize * 8 ||
        sb->s_inodes_per_group % inodesPerBlock ||
        groups * sb->s_inodes_per_group != sb->s_inodes_count)
        return STATUS_DISK_CORRUPT_ERROR;

    geometry.GroupCount = (ULONG)groups;
    geometry.ReadOnly = !Ext4WritableFormat(sb);
    *result = geometry;
    return STATUS_SUCCESS;
}

NTSTATUS Ext4CheckAtomicGeometryEx(ULONG Logical, ULONG Physical, ULONG DeviceOffset,
    ULONGLONG PartitionOffset, ULONGLONG PartitionBytes, ULONG BlockBytes, BOOLEAN Checksummed, PULONG Reason)
{
    ULONG required = Checksummed ? SUPER_BLOCK_SIZE : 512;
    ULONGLONG phase;
    C_ASSERT(SUPER_BLOCK_SIZE == EXT4_DIAG_CHECKSUM_SUPERBLOCK_BYTES);
    if (Reason) *Reason = EXT4_DIAG_REASON_NONE;
    if (!Logical || (Logical & (Logical - 1)) || !Physical || (Physical & (Physical - 1)) ||
        Physical < Logical || Physical % Logical || DeviceOffset == MAXULONG || DeviceOffset >= Physical ||
        DeviceOffset % Logical || (BlockBytes != 1024 && BlockBytes != 2048 && BlockBytes != 4096) ||
        BlockBytes < Logical || BlockBytes % Logical || !PartitionBytes || PartitionBytes % Logical)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (Physical < required) {
        if (Checksummed && Reason) *Reason = EXT4_DIAG_REASON_CHECKSUM_ATOMIC_TOO_SMALL;
        return STATUS_NOT_SUPPORTED;
    }
    phase = (PartitionOffset % Physical + DeviceOffset) % Physical;
    if (((phase + SUPER_BLOCK_OFFSET) % Physical) + required > Physical)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    /* A preserving RMW must stay within the partition's ownership. Refuse
     * partially owned physical sectors at either end of this storage volume. */
    if (phase || PartitionBytes % Physical) return STATUS_DEVICE_CONFIGURATION_ERROR;
    return STATUS_SUCCESS;
}

NTSTATUS Ext4CheckAtomicGeometry(ULONG Logical, ULONG Physical, ULONG DeviceOffset,
    ULONGLONG PartitionOffset, ULONGLONG PartitionBytes, ULONG BlockBytes, BOOLEAN Checksummed)
{
    return Ext4CheckAtomicGeometryEx(Logical, Physical, DeviceOffset, PartitionOffset,
        PartitionBytes, BlockBytes, Checksummed, NULL);
}

/* ATA pass-through transport success does not imply command success. Require
 * a completed, ready non-data command; an unchanged EA command byte is invalid. */
NTSTATUS Ext4CheckAtaFlushResult(UCHAR Status, ULONG TransferBytes)
{
    return Ext4AtaBarrierGood(Status, TransferBytes) ? STATUS_SUCCESS : STATUS_IO_DEVICE_ERROR;
}

NTSTATUS Ext4CheckScsiFlushResult(const VOID *Packet, ULONG Returned, ULONG Capacity)
{
    switch (Ext4ScsiBarrierResult(Packet, Returned, Capacity)) {
    case Ext4ScsiBarrierGood: return STATUS_SUCCESS;
    case Ext4ScsiBarrierFailed: return STATUS_IO_DEVICE_ERROR;
    default: return STATUS_DEVICE_DATA_ERROR;
    }
}

