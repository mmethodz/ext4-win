/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4lookup.h"
#include "ext4namespace_tx.h"

/* Use the existing volume cache, not a second pathname/identity cache. The
 * ordinary lookup owns directory serialization. Unsupported trees and every
 * miss return to its existing exact-first, ambiguity-safe UTF-8 scan. */
NTSTATUS Ext4LookupIndexedExact(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb,
    PEXT2_MCB Parent, const UCHAR *Name, ULONG Bytes, PULONG Inode)
{
    struct inode *dir;
    struct buffer_head *rootBh = NULL, *leafBh = NULL;
    struct dx_root *root;
    struct dx_countlimit *counts;
    struct dx_hash_info hash = {0};
    UCHAR seen[512] = {0};
    ULONG blocks, count, limit, i, position, low, high, flags, previous = 0;
    NTSTATUS status = STATUS_NOT_FOUND;
    if (!Parent || !Vcb || !Vcb->SuperBlock || Vcb->BlockSize < 1024 || Vcb->BlockSize > 4096 ||
        (Vcb->BlockSize & (Vcb->BlockSize - 1))) return STATUS_NOT_FOUND;
    dir = &Parent->Inode;
    if (!Name || !Bytes || Bytes > 255 || !Inode || dir->i_sb != &Vcb->sb ||
        !S_ISDIR(dir->i_mode) || dir->i_flags != (EXT4_EXTENTS_FL | EXT4_INDEX_FL) ||
        !(Vcb->SuperBlock->s_feature_compat & EXT4_FEATURE_COMPAT_DIR_INDEX) ||
        !(Vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE) ||
        dir->i_size <= Vcb->BlockSize || dir->i_size % Vcb->BlockSize ||
        dir->i_size / Vcb->BlockSize > sizeof(seen) ||
        (Name[0] == '.' && (Bytes == 1 || (Bytes == 2 && Name[1] == '.')))) return STATUS_NOT_FOUND;
    flags = Vcb->SuperBlock->s_flags & (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH);
    if (flags == (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH)) return STATUS_NOT_FOUND;
    /* With no signedness recorded, ASCII hashes are unambiguous. */
    if (!flags) for (i = 0; i < Bytes; ++i) if (Name[i] >= 128) return STATUS_NOT_FOUND;
    blocks = (ULONG)(dir->i_size / Vcb->BlockSize);
    __try {
        int error = 0;
        rootBh = ext3_bread(Context, dir, 0, &error);
        if (!rootBh || rootBh->b_size != Vcb->BlockSize) __leave;
        root = (struct dx_root *)rootBh->b_data;
        if (root->dot.inode != dir->i_ino || root->dot.rec_len != 12 || root->dot.name_len != 1 ||
            root->dot.file_type != EXT4_FT_DIR || root->dot_name[0] != '.' ||
            !root->dotdot.inode || root->dotdot.inode > Vcb->SuperBlock->s_inodes_count ||
            root->dotdot.rec_len != Vcb->BlockSize - 12 || root->dotdot.name_len != 2 ||
            root->dotdot.file_type != EXT4_FT_DIR || root->dotdot_name[0] != '.' || root->dotdot_name[1] != '.' ||
            root->info.reserved_zero || root->info.info_length != 8 || root->info.indirect_levels ||
            root->info.unused_flags || root->info.hash_version > DX_HASH_TEA) __leave;
        counts = (struct dx_countlimit *)root->entries;
        limit = (Vcb->BlockSize - 32 - (ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct dx_tail) : 0)) / sizeof(struct dx_entry);
        count = counts->count;
        if (counts->limit != limit || !count || count > limit || count != blocks - 1 ||
            (ext4_has_metadata_csum(&Vcb->sb) &&
             ((struct dx_tail *)((PUCHAR)root + 32 + limit * sizeof(struct dx_entry)))->dt_reserved)) __leave;
        for (i = 0; i < count; ++i) {
            ULONG block = root->entries[i].block;
            if (!block || block >= blocks || seen[block] || (i && root->entries[i].hash < previous)) __leave;
            seen[block] = 1;
            if (i) previous = root->entries[i].hash;
        }
        /* A recognized layout with a bad checksum must not reach the legacy
         * scanner, which does not validate indexed-directory checksums. */
        if (!ext4_dx_csum_verify(dir, (struct ext4_dir_entry *)root)) {
            status = STATUS_DISK_CORRUPT_ERROR;
            __leave;
        }
        hash.hash_version = root->info.hash_version + (flags == EXT2_FLAGS_UNSIGNED_HASH ? 3 : 0);
        hash.seed = Vcb->sbi.s_hash_seed;
        if (ext3_dirhash((const char *)Name, Bytes, &hash)) __leave;
        /* First entry has an implicit hash of zero. Equal-hash overflow
         * entries carry bit zero and must be visited after the first leaf. */
        low = 1; high = count;
        while (low < high) {
            ULONG middle = low + (high - low) / 2;
            if (root->entries[middle].hash <= hash.hash) low = middle + 1;
            else high = middle;
        }
        position = low - 1;
        do {
            ULONG offset = 0, end = Vcb->BlockSize -
                (ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct ext4_dir_entry_tail) : 0);
            NTSTATUS validation;
            leafBh = ext3_bread(Context, dir, root->entries[position].block, &error);
            if (!leafBh || leafBh->b_size != Vcb->BlockSize) __leave;
            validation = Ext4ValidateDirectoryBlock(dir, (PUCHAR)leafBh->b_data);
            if (!NT_SUCCESS(validation)) {
                if (ext4_has_metadata_csum(&Vcb->sb) &&
                    !ext4_dirent_csum_verify(dir, (struct ext4_dir_entry *)leafBh->b_data))
                    status = STATUS_DISK_CORRUPT_ERROR;
                __leave;
            }
            while (offset < end) {
                struct ext4_dir_entry_2 *entry = (struct ext4_dir_entry_2 *)(leafBh->b_data + offset);
                if (entry->inode && entry->name_len == Bytes &&
                    RtlCompareMemory(entry->name, Name, Bytes) == Bytes) {
                    *Inode = entry->inode;
                    status = STATUS_SUCCESS;
                    __leave;
                }
                offset += entry->rec_len;
            }
            brelse(leafBh); leafBh = NULL;
            ++position;
        } while (position < count && (root->entries[position].hash & ~1u) == hash.hash);
    } __finally {
        if (leafBh) brelse(leafBh);
        if (rootBh) brelse(rootBh);
    }
    return status;
}
