/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef EXT4_WRITE_CACHE_H
#define EXT4_WRITE_CACHE_H

/* Caller holds volume and file MainResource exclusively until the transaction
 * and cache-size publication complete. Multi-link in-place writes additionally
 * retain and lock all pathname caches through the alias guard below. */
NTSTATUS Ext4PrepareWriteCaches(PEXT2_FCB Fcb, PLARGE_INTEGER offset, ULONG length);
NTSTATUS Ext4PublishWriteCaches(PEXT2_FCB Fcb, PFILE_OBJECT FileObject);
NTSTATUS Ext4AllocatedWriteBlock(struct inode *Inode, ULONGLONG Logical, ULONGLONG *Home);
NTSTATUS Ext4AcquireWritableSection(PEXT2_FCB Fcb);
NTSTATUS Ext4WriteMappedPages(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb);
NTSTATUS Ext4FlushMappedTimes(PEXT2_FCB Fcb);
VOID Ext4ReleaseMappedSession(PEXT2_FCB Fcb);

typedef struct _EXT4_ALIAS_CACHE_GUARD {
    PEXT2_FCB *Aliases;
    ULONG Count;
    ULONG Locked;
    PEXT2_MCB *Paths;
    ULONG PathCount;
    PEXT2_FCB PagingSource;
    ULONG PagingLocked;
} EXT4_ALIAS_CACHE_GUARD;

/* Collection holds volume MainResource. Wait=TRUE requires that the caller
 * holds no file MainResource, preserving inode-table/reaper lock ordering. */
NTSTATUS Ext4CollectAliasWriteCaches(PEXT2_FCB Fcb, EXT4_ALIAS_CACHE_GUARD *Guard, BOOLEAN Wait);
NTSTATUS Ext4PrepareCollectedWriteCaches(PEXT2_FCB Fcb, PLARGE_INTEGER Offset, ULONG Length,
    EXT4_ALIAS_CACHE_GUARD *Guard);
VOID Ext4PublishAliasWriteCaches(PEXT2_FCB Fcb, const EXT4_ALIAS_CACHE_GUARD *Guard);
VOID Ext4UnlockAliasWriteCaches(EXT4_ALIAS_CACHE_GUARD *Guard);
VOID Ext4ReleaseAliasWriteCaches(EXT4_ALIAS_CACHE_GUARD *Guard);

#endif
