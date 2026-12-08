/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4indexed_dir.h"
#include "ext4namespace_tx.h"
#include "ext4volume_tx.h"

/* Removing a leaf entry does not change a hash range. Linux permits an empty
 * indexed leaf, so no index compaction, rebalance, or block disposal is needed.
 * Require every directory block to be represented exactly once by the root;
 * layouts requiring an internal dx node or external extent block are refused. */
NTSTATUS Ext4FindIndexedEntry(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONG Inode, ULONGLONG *Home, PULONG Position)
{
    UCHAR *rootImage = NULL, *leaf = NULL, seen[128] = {0};
    ULONGLONG homes[128] = {0}, rootHome;
    struct dx_root *root;
    struct dx_countlimit *counts;
    ULONG blocks, count, limit, i, j, previousHash = 0;
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (!Vcb || !Directory || !Name || !Bytes || Bytes > 255 || !Inode || !Home || !Position ||
        !S_ISDIR(Directory->i_mode) || Directory->i_flags != (EXT4_EXTENTS_FL | EXT4_INDEX_FL) ||
        Directory->i_file_acl || Directory->i_needs_acl || Directory->i_size <= 0 ||
        Directory->i_size % Vcb->BlockSize || Directory->i_size / Vcb->BlockSize > 128)
        return STATUS_NOT_SUPPORTED;
    *Home = 0; *Position = MAXULONG;
    blocks = (ULONG)(Directory->i_size / Vcb->BlockSize);
    if (blocks < 2) return STATUS_NOT_SUPPORTED;
    __try {
        rootImage = Ext2AllocatePool(NonPagedPool, Vcb->BlockSize, 'hT4E');
        leaf = Ext2AllocatePool(NonPagedPool, Vcb->BlockSize, 'hT4E');
        if (!rootImage || !leaf) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        status = Ext4DirectoryBlockHome(Directory, 0, &rootHome);
        if (!NT_SUCCESS(status)) __leave;
        if (!Ext4VolumeDataBlock(Vcb->VolumeTx, rootHome)) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        status = Ext4RawVolumeRead(Vcb, rootHome, rootImage);
        if (!NT_SUCCESS(status)) __leave;
        root = (struct dx_root *)rootImage;
        if (root->dot.inode != Directory->i_ino || root->dot.rec_len != 12 || root->dot.name_len != 1 ||
            root->dot_name[0] != '.' || root->dot.file_type != EXT4_FT_DIR || !root->dotdot.inode ||
            root->dotdot.inode > Vcb->SuperBlock->s_inodes_count || root->dotdot.file_type != EXT4_FT_DIR ||
            root->dotdot.rec_len != Vcb->BlockSize - 12 ||
            root->dotdot.name_len != 2 || root->dotdot_name[0] != '.' || root->dotdot_name[1] != '.' ||
            root->info.reserved_zero || root->info.info_length != 8 || root->info.unused_flags) {
            status = STATUS_DISK_CORRUPT_ERROR; __leave;
        }
        if (root->info.indirect_levels || root->info.hash_version > 5) { status = STATUS_NOT_SUPPORTED; __leave; }
        counts = (struct dx_countlimit *)root->entries;
        limit = (Vcb->BlockSize - 32 - (ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct dx_tail) : 0)) / sizeof(struct dx_entry);
        count = counts->count;
        if (counts->limit != limit || !count || count > limit || count != blocks - 1 ||
            (ext4_has_metadata_csum(&Vcb->sb) &&
             ((struct dx_tail *)(rootImage + 32 + limit * sizeof(struct dx_entry)))->dt_reserved) ||
            !ext4_dx_csum_verify(Directory, (struct ext4_dir_entry *)rootImage)) {
            status = STATUS_DISK_CORRUPT_ERROR; __leave;
        }
        for (i = 0; i < count; ++i) {
            ULONG logical = root->entries[i].block;
            if (!logical || logical >= blocks || seen[logical] || (i && root->entries[i].hash < previousHash)) {
                status = STATUS_DISK_CORRUPT_ERROR; __leave;
            }
            if (i) previousHash = root->entries[i].hash;
            seen[logical] = 1;
            status = Ext4DirectoryBlockHome(Directory, logical, &homes[i]);
            if (!NT_SUCCESS(status)) __leave;
            if (homes[i] == rootHome || !Ext4VolumeDataBlock(Vcb->VolumeTx, homes[i])) {
                status = STATUS_DISK_CORRUPT_ERROR; __leave;
            }
            for (j = 0; j < i; ++j) if (homes[j] == homes[i]) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            status = Ext4RawVolumeRead(Vcb, homes[i], leaf);
            if (NT_SUCCESS(status)) status = Ext4ValidateDirectoryBlock(Directory, leaf);
            if (!NT_SUCCESS(status)) __leave;
            {
                ULONG offset = 0, end = Vcb->BlockSize - (ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct ext4_dir_entry_tail) : 0);
                while (offset < end) {
                    struct ext4_dir_entry_2 *entry = (struct ext4_dir_entry_2 *)(leaf + offset);
                    if (entry->inode && ((entry->name_len == 1 && entry->name[0] == '.') ||
                        (entry->name_len == 2 && entry->name[0] == '.' && entry->name[1] == '.'))) {
                        status = STATUS_DISK_CORRUPT_ERROR; __leave;
                    }
                    if (entry->inode && entry->name_len == Bytes && RtlCompareMemory(entry->name, Name, Bytes) == Bytes) {
                        if (*Home || entry->inode != Inode || entry->file_type != EXT4_FT_REG_FILE) {
                            status = STATUS_DISK_CORRUPT_ERROR; __leave;
                        }
                        *Home = homes[i]; *Position = offset;
                    }
                    offset += entry->rec_len;
                }
            }
        }
        status = *Home ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    } __finally {
        if (leaf) Ext2FreePool(leaf, 'hT4E');
        if (rootImage) Ext2FreePool(rootImage, 'hT4E');
    }
    if (!NT_SUCCESS(status)) { *Home = 0; *Position = MAXULONG; }
    return status;
}
