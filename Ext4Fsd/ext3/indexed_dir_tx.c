/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4indexed_dir.h"
#include "ext4namespace_tx.h"
#include "ext4volume_tx.h"
#include "ext4lookup.h"

/* Removing an entry or inserting into its routed leaf needs no index edit.
 * Linux permits empty leaves after deletion. Require every directory block to
 * be represented exactly once by the root; layouts requiring an internal dx
 * node or external extent block are refused. Insertion additionally verifies
 * every live name against the retained hash ranges before selecting space. */
static NTSTATUS QueryIndexedDirectory(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONG Inode, BOOLEAN Insert,
    ULONGLONG *Home, PULONG Position, PBOOLEAN Split)
{
    UCHAR *rootImage = NULL, *leaf = NULL, seen[128] = {0};
    ULONGLONG homes[128] = {0}, rootHome;
    struct dx_root *root;
    struct dx_countlimit *counts;
    ULONG blocks, count, limit, i, j, previousHash = 0, route = 0, hashFlags = 0;
    ULONG required = (8 + Bytes + 3) & ~3u;
    struct dx_hash_info hash = {0};
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (!Vcb || !Vcb->SuperBlock || Vcb->BlockSize < 1024 || Vcb->BlockSize > 4096 ||
        (Vcb->BlockSize & (Vcb->BlockSize - 1)) ||
        !Directory || Directory->i_sb != &Vcb->sb || !Name || !Bytes || Bytes > 255 ||
        (!Insert && !Inode) || !Home || !Position || (Insert && !Split) ||
        !S_ISDIR(Directory->i_mode) || Directory->i_flags != (EXT4_EXTENTS_FL | EXT4_INDEX_FL) ||
        Directory->i_file_acl || Directory->i_needs_acl || Directory->i_size <= 0 ||
        Directory->i_size % Vcb->BlockSize || Directory->i_size / Vcb->BlockSize > 128)
        return STATUS_NOT_SUPPORTED;
    *Home = 0; *Position = MAXULONG;
    if (Insert) {
        *Split = FALSE;
        if (!(Vcb->SuperBlock->s_feature_compat & EXT4_FEATURE_COMPAT_DIR_INDEX) ||
            !(Vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE))
            return STATUS_NOT_SUPPORTED;
        hashFlags = Vcb->SuperBlock->s_flags & (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH);
        if (hashFlags == (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH)) return STATUS_NOT_SUPPORTED;
    }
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
        if (Insert) {
            /* Keep the same hash versions as the native exact lookup. Linux
             * records signedness in the superblock for root versions 0..2. */
            if (root->info.hash_version > DX_HASH_TEA) { status = STATUS_NOT_SUPPORTED; __leave; }
            if (!hashFlags) for (j = 0; j < Bytes; ++j) if (Name[j] >= 128) {
                status = STATUS_NOT_SUPPORTED; __leave;
            }
            hash.hash_version = root->info.hash_version + (hashFlags == EXT2_FLAGS_UNSIGNED_HASH ? 3 : 0);
            hash.seed = Vcb->SuperBlock->s_hash_seed;
            if (ext3_dirhash((const char *)Name, Bytes, &hash)) { status = STATUS_NOT_SUPPORTED; __leave; }
        }
        counts = (struct dx_countlimit *)root->entries;
        limit = (Vcb->BlockSize - 32 - (ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct dx_tail) : 0)) / sizeof(struct dx_entry);
        count = counts->count;
        if (counts->limit != limit || !count || count > limit || count != blocks - 1 ||
            (ext4_has_metadata_csum(&Vcb->sb) &&
             ((struct dx_tail *)(rootImage + 32 + limit * sizeof(struct dx_entry)))->dt_reserved) ||
            !ext4_dx_csum_verify(Directory, (struct ext4_dir_entry *)rootImage)) {
            status = STATUS_DISK_CORRUPT_ERROR; __leave;
        }
        /* Validate the whole index before using a following boundary as a
         * range limit. Entry zero's hash word is really count/limit. */
        for (i = 0; i < count; ++i) {
            ULONG logical = root->entries[i].block;
            if (!logical || logical >= blocks || seen[logical] || (i && root->entries[i].hash < previousHash)) {
                status = STATUS_DISK_CORRUPT_ERROR; __leave;
            }
            if (i) previousHash = root->entries[i].hash;
            if (Insert && i && root->entries[i].hash <= hash.hash) route = i;
            seen[logical] = 1;
            status = Ext4DirectoryBlockHome(Directory, logical, &homes[i]);
            if (!NT_SUCCESS(status)) __leave;
            if (homes[i] == rootHome || !Ext4VolumeDataBlock(Vcb->VolumeTx, homes[i])) {
                status = STATUS_DISK_CORRUPT_ERROR; __leave;
            }
            for (j = 0; j < i; ++j) if (homes[j] == homes[i]) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        }
        for (i = 0; i < count; ++i) {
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
                        if (!Insert && (*Home || entry->inode != Inode || entry->file_type != EXT4_FT_REG_FILE)) {
                            status = STATUS_DISK_CORRUPT_ERROR; __leave;
                        }
                        if (!Insert) { *Home = homes[i]; *Position = offset; }
                    }
                    if (Insert && entry->inode) {
                        struct dx_hash_info existing = hash;
                        ULONG lower = i ? root->entries[i].hash & ~1u : 0;
                        ULONG upper = i + 1 < count ? root->entries[i + 1].hash : 0;
                        if (!hashFlags) for (j = 0; j < entry->name_len; ++j) if ((UCHAR)entry->name[j] >= 128) {
                            status = STATUS_NOT_SUPPORTED; __leave;
                        }
                        if (ext3_dirhash(entry->name, entry->name_len, &existing) || existing.hash < lower ||
                            (i + 1 < count && (existing.hash > (upper & ~1u) ||
                             (existing.hash == (upper & ~1u) && !(upper & 1))))) {
                            status = STATUS_DISK_CORRUPT_ERROR; __leave;
                        }
                        if (Ext4Utf8NamesEqual((const UCHAR *)entry->name, entry->name_len, Name, Bytes)) {
                            status = STATUS_OBJECT_NAME_COLLISION; __leave;
                        }
                    }
                    if (Insert && i == route && !*Home) {
                        ULONG used = (8 + entry->name_len + 3) & ~3u;
                        if ((!entry->inode && entry->rec_len >= required) ||
                            (entry->inode && entry->rec_len - used >= required)) {
                            *Home = homes[i]; *Position = offset; *Split = !!entry->inode;
                        }
                    }
                    offset += entry->rec_len;
                }
            }
        }
        status = *Home ? STATUS_SUCCESS : Insert ? STATUS_NOT_SUPPORTED : STATUS_OBJECT_NAME_NOT_FOUND;
    } __finally {
        if (leaf) Ext2FreePool(leaf, 'hT4E');
        if (rootImage) Ext2FreePool(rootImage, 'hT4E');
    }
    if (!NT_SUCCESS(status)) { *Home = 0; *Position = MAXULONG; if (Split) *Split = FALSE; }
    return status;
}

NTSTATUS Ext4FindIndexedEntry(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONG Inode, ULONGLONG *Home, PULONG Position)
{
    return QueryIndexedDirectory(Vcb, Directory, Name, Bytes, Inode, FALSE, Home, Position, NULL);
}

/* No root/hash/extent edits: a full routed leaf requires a split, which this
 * operation refuses before any inode allocation or transaction begins. */
NTSTATUS Ext4FindIndexedSlot(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONGLONG *Home, PULONG Position, PBOOLEAN Split)
{
    return QueryIndexedDirectory(Vcb, Directory, Name, Bytes, 0, TRUE, Home, Position, Split);
}
