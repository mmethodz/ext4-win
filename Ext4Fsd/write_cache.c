/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4write_cache.h"
#include "ext4volume_tx.h"
#include "ext4meta_tx.h"
#include "ext4open.h"

#ifdef EXT4_CACHE_DIAGNOSTICS
extern PEXT2_GLOBAL Ext2Global;
static VOID CacheRefusal(PEXT2_FCB Fcb, ULONG Reason, ULONG Attempts, NTSTATUS RawStatus)
{
    PIO_ERROR_LOG_PACKET packet;
    ULONG bytes = FIELD_OFFSET(IO_ERROR_LOG_PACKET, DumpData) + 6 * sizeof(ULONG);
    packet = IoAllocateErrorLogEntry(Ext2Global->DiskdevObject, (UCHAR)bytes);
    if (!packet) return;
    RtlZeroMemory(packet, bytes);
    packet->ErrorCode = IO_ERR_DRIVER_ERROR;
    packet->FinalStatus = STATUS_USER_MAPPED_FILE;
    packet->UniqueErrorValue = 0xc4c10000u | Reason;
    packet->DumpDataSize = 6 * sizeof(ULONG);
    packet->DumpData[0] = Reason;
    packet->DumpData[1] = Attempts;
    packet->DumpData[2] = Fcb->Inode->i_ino;
    packet->DumpData[3] = Fcb->Inode->i_generation;
    packet->DumpData[4] = Fcb->Inode->i_nlink;
    packet->DumpData[5] = RawStatus;
    IoWriteErrorLogEntry(packet);
}
#else
#define CacheRefusal(Fcb, Reason, Attempts, RawStatus) ((void)0)
#endif

NTSTATUS Ext4PrepareWriteCaches(PEXT2_FCB Fcb, PLARGE_INTEGER offset, ULONG length)
{
    PEXT2_VCB Vcb = Fcb->Vcb;
    PLIST_ENTRY entry;
    NTSTATUS status = STATUS_SUCCESS;
    IO_STATUS_BLOCK iosb = {0};
    UNREFERENCED_PARAMETER(offset);
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Vcb->MainResource));
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_CANT_WAIT;
    if (!length) return STATUS_SUCCESS;
    if (Fcb->Inode->i_nlink != 1) return STATUS_NOT_SUPPORTED;

    /* A pathname FCB cannot represent two independent caches for one inode.
     * Refuse that case until the stream is shared by all directory entries. */
    /* Close takes FcbLock before the file resource. Never wait here with the
     * opposite lock order while another handle is releasing its final FCB. */
    if (!ExAcquireResourceSharedLite(&Vcb->FcbLock, FALSE)) return STATUS_CANT_WAIT;
    for (entry = Vcb->FcbList.Flink; entry != &Vcb->FcbList; entry = entry->Flink) {
        PEXT2_FCB alias = CONTAINING_RECORD(entry, EXT2_FCB, Next);
        if (alias != Fcb && alias->Inode->i_ino == Fcb->Inode->i_ino &&
            alias->Inode->i_generation == Fcb->Inode->i_generation) {
            status = STATUS_NOT_SUPPORTED;
            break;
        }
    }
    ExReleaseResourceLite(&Vcb->FcbLock);
    if (!NT_SUCCESS(status)) return status;

    /* Zero means the whole stream. This catches mapped readers and executable
     * images whose pages cannot be invalidated before the storage write. */
    if (!MmCanFileBeTruncated(&Fcb->SectionObject, NULL)) {
        CacheRefusal(Fcb, 1, 0, STATUS_USER_MAPPED_FILE);
        return STATUS_USER_MAPPED_FILE;
    }
    if (!Fcb->SectionObject.DataSectionObject) return STATUS_SUCCESS;
    CcFlushCache(&Fcb->SectionObject, NULL, 0, &iosb);
    if (!NT_SUCCESS(iosb.Status)) return iosb.Status;
    if (!CcPurgeCacheSection(&Fcb->SectionObject, NULL, 0, FALSE)) return STATUS_USER_MAPPED_FILE;
    return STATUS_SUCCESS;
}

NTSTATUS Ext4PublishWriteCaches(PEXT2_FCB Fcb, PFILE_OBJECT FileObject)
{
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(FileObject);
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    if (Fcb->SectionObject.SharedCacheMap) {
        __try {
            status = CcSetCacheFileSizes(&Fcb->SectionObject, (PCC_FILE_SIZES)&Fcb->Header.AllocationSize);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }
    }
    return status;
}

/* Section creation owns these resources in volume/file order. The retained
 * session outlives the mapping's file object and its paging I/O callbacks. */
NTSTATUS Ext4AcquireWritableSection(PEXT2_FCB Fcb)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    ULONGLONG logical, blocks, home;
    NTSTATUS status;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&vcb->MainResource));
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    if (!vcb->VolumeTx || !IsMounted(vcb) ||
        FlagOn(vcb->Flags, VCB_DISMOUNT_PENDING | VCB_DEVICE_REMOVED | VCB_TX_DRAINING))
        return STATUS_VOLUME_DISMOUNTED;
    if (!Ext4WritableInodeAllowed(Fcb->Inode) || Fcb->Inode->i_nlink != 1 ||
        Fcb->Inode->i_size <= 0 || !S_ISREG(Fcb->Inode->i_mode)) return STATUS_NOT_SUPPORTED;
    blocks = 1 + ((ULONGLONG)Fcb->Inode->i_size - 1) / vcb->BlockSize;
    for (logical = 0; logical < blocks; ++logical) {
        status = Ext4AllocatedWriteBlock(Fcb->Inode, logical, &home);
        if (!NT_SUCCESS(status)) return status;
        if (!Ext4VolumeDataBlock(vcb->VolumeTx, home)) return STATUS_FILE_CORRUPT_ERROR;
    }
    if (Fcb->MappedTx) return Fcb->MappedTx == vcb->VolumeTx ? STATUS_SUCCESS : STATUS_VOLUME_DISMOUNTED;
    if (!Ext4ReferenceVolumeTx(vcb->VolumeTx)) return STATUS_VOLUME_DISMOUNTED;
    Fcb->MappedTx = vcb->VolumeTx;
    return STATUS_SUCCESS;
}

VOID Ext4ReleaseMappedSession(PEXT2_FCB Fcb)
{
    EXT4_VOLUME_TX *session = InterlockedExchangePointer((PVOID volatile *)&Fcb->MappedTx, NULL);
    if (session) Ext4DereferenceVolumeTx(session);
}

static NTSTATUS PurgeAliasCache(PEXT2_FCB Fcb, PLARGE_INTEGER Offset, ULONG Length)
{
    IO_STATUS_BLOCK result = {0};
    ULONG attempt;
    LARGE_INTEGER delay;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->PagingIoResource));
    /* This is an in-place update, not a truncate. Read-only data views can
     * remain open: the coherency API invalidates them while PagingIoResource
     * excludes faults until the disk transaction completes. */
    if (!MmFlushImageSection(&Fcb->SectionObject, MmFlushForWrite) ||
        MmDoesFileHaveUserWritableReferences(&Fcb->SectionObject)) {
        CacheRefusal(Fcb, 4, 0, STATUS_USER_MAPPED_FILE);
        return STATUS_USER_MAPPED_FILE;
    }
    if (!Fcb->SectionObject.DataSectionObject || !Length) return STATUS_SUCCESS;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_CANT_WAIT;
    for (attempt = 0; ; ++attempt) {
        CcCoherencyFlushAndPurgeCache(&Fcb->SectionObject, Offset, Length, &result, 0);
        if (result.Status != STATUS_CACHE_PAGE_LOCKED) return result.Status;
        /* Physical reads release the paging resource before completion has
         * finished unlocking their pages. Allow that bounded completion tail
         * to drain while new faults remain excluded. No storage write has
         * started, and this never retries an uncertain journal transaction. */
        if (attempt == 4) {
            CacheRefusal(Fcb, 2, attempt + 1, result.Status);
            return STATUS_USER_MAPPED_FILE;
        }
        delay.QuadPart = -10000LL * (1LL << (attempt * 2));
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
}

NTSTATUS Ext4CollectAliasWriteCaches(PEXT2_FCB Fcb, EXT4_ALIAS_CACHE_GUARD *Guard, BOOLEAN Wait)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    PLIST_ENTRY link;
    ULONG count = 0;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&vcb->MainResource));
    RtlZeroMemory(Guard, sizeof(*Guard));
    if (!Fcb->InodeAccess) return STATUS_NOT_SUPPORTED;
    /* Close can hold FcbLock while waiting for the caller's file resource. */
    if (!ExAcquireResourceSharedLite(&vcb->FcbLock, Wait)) return STATUS_CANT_WAIT;
    for (link = vcb->FcbList.Flink; link != &vcb->FcbList; link = link->Flink) {
        PEXT2_FCB alias = CONTAINING_RECORD(link, EXT2_FCB, Next);
        if (alias != Fcb && alias->InodeAccess == Fcb->InodeAccess) ++count;
    }
    if (count) {
        Guard->Aliases = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * sizeof(*Guard->Aliases), 'gA4E');
        if (!Guard->Aliases) {
            ExReleaseResourceLite(&vcb->FcbLock);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        for (link = vcb->FcbList.Flink; link != &vcb->FcbList; link = link->Flink) {
            PEXT2_FCB alias = CONTAINING_RECORD(link, EXT2_FCB, Next);
            if (alias != Fcb && alias->InodeAccess == Fcb->InodeAccess) {
                Ext2ReferXcb(&alias->ReferenceCount);
                Guard->Aliases[Guard->Count++] = alias;
            }
        }
    }
    ExReleaseResourceLite(&vcb->FcbLock);
    if (Fcb->Inode->i_nlink == 1) return Guard->Count ? STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
    /* A previously opened alias can keep an MCB after its FCB was reaped.
     * Retain those pathname metadata records too, so reopening cannot observe
     * the old inode times after this transaction commits. */
    if (!ExAcquireResourceSharedLite(&vcb->McbLock, Wait)) return STATUS_CANT_WAIT;
    count = 0;
    for (link = vcb->McbList.Flink; link != &vcb->McbList; link = link->Flink) {
        PEXT2_MCB path = CONTAINING_RECORD(link, EXT2_MCB, Link);
        if (path->Inode.i_ino == Fcb->Inode->i_ino &&
            path->Inode.i_generation == Fcb->Inode->i_generation) ++count;
    }
    if (count) {
        Guard->Paths = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * sizeof(*Guard->Paths), 'gA4E');
        if (!Guard->Paths) {
            ExReleaseResourceLite(&vcb->McbLock);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        for (link = vcb->McbList.Flink; link != &vcb->McbList; link = link->Flink) {
            PEXT2_MCB path = CONTAINING_RECORD(link, EXT2_MCB, Link);
            if (path->Inode.i_ino == Fcb->Inode->i_ino &&
                path->Inode.i_generation == Fcb->Inode->i_generation) {
                Ext2ReferMcb(path);
                Guard->Paths[Guard->PathCount++] = path;
            }
        }
    }
    ExReleaseResourceLite(&vcb->McbLock);
    return STATUS_SUCCESS;
}

NTSTATUS Ext4PrepareCollectedWriteCaches(PEXT2_FCB Fcb, PLARGE_INTEGER Offset, ULONG Length,
    EXT4_ALIAS_CACHE_GUARD *Guard)
{
    ULONG count;
    NTSTATUS status;
    IO_STATUS_BLOCK result = {0};
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->Vcb->MainResource));
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    if (Fcb->Inode->i_nlink == 1) {
        if (Guard->Count) return STATUS_NOT_SUPPORTED;
        if (!MmCanFileBeTruncated(&Fcb->SectionObject, NULL)) {
            CacheRefusal(Fcb, 1, 0, STATUS_USER_MAPPED_FILE);
            return STATUS_USER_MAPPED_FILE;
        }
        /* Closed writable views can still have modified pages. Let their
         * paging writes finish before taking PagingIoResource exclusively.
         * MainResource excludes new sections and ordinary cached readers. */
        if (Fcb->SectionObject.DataSectionObject) {
            CcFlushCache(&Fcb->SectionObject, NULL, 0, &result);
            if (!NT_SUCCESS(result.Status)) return result.Status;
        }
        Guard->PagingSource = Fcb;
        ExAcquireResourceExclusiveLite(&Fcb->PagingIoResource, TRUE);
        Guard->PagingLocked = 1;
        if (!Fcb->SectionObject.DataSectionObject) return STATUS_SUCCESS;
        if (CcPurgeCacheSection(&Fcb->SectionObject, NULL, 0, FALSE)) return STATUS_SUCCESS;
        CacheRefusal(Fcb, 3, 1, STATUS_USER_MAPPED_FILE);
        return STATUS_USER_MAPPED_FILE;
    }
    /* Vcb MainResource excludes other native writers and new pathname FCBs.
     * Existing readers and section creation use their pathname's MainResource. */
    for (Guard->Locked = 0; Guard->Locked < Guard->Count; ++Guard->Locked) {
        ExAcquireResourceExclusiveLite(&Guard->Aliases[Guard->Locked]->MainResource, TRUE);
    }
    /* A cached read can leave a paging read in flight after it releases the
     * file resource. Drain those reads and exclude faults until the new disk
     * bytes have committed; otherwise a purge can race a stale page fill. */
    Guard->PagingSource = Fcb;
    ExAcquireResourceExclusiveLite(&Fcb->PagingIoResource, TRUE);
    Guard->PagingLocked = 1;
    for (count = 0; count < Guard->Count; ++count) {
        ExAcquireResourceExclusiveLite(&Guard->Aliases[count]->PagingIoResource, TRUE);
        ++Guard->PagingLocked;
    }
    status = PurgeAliasCache(Fcb, Offset, Length);
    if (!NT_SUCCESS(status)) return status;
    for (count = 0; count < Guard->Count; ++count) {
        PEXT2_FCB alias = Guard->Aliases[count];
        if (alias->Inode->i_size != Fcb->Inode->i_size || alias->Inode->i_nlink != Fcb->Inode->i_nlink ||
            !Ext4WritableDataInodeAllowed(alias->Inode)) return STATUS_FILE_CORRUPT_ERROR;
        status = PurgeAliasCache(alias, Offset, Length);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

VOID Ext4PublishAliasWriteCaches(PEXT2_FCB Fcb, const EXT4_ALIAS_CACHE_GUARD *Guard)
{
    ULONG i;
    for (i = 0; i < Guard->Count; ++i) {
        PEXT2_FCB alias = Guard->Aliases[i];
        /* Per-path inode ownership and extent maps remain attached to their
         * original MCB. In-place data writes change only these inode times. */
        alias->Inode->i_mtime = Fcb->Inode->i_mtime;
        alias->Inode->i_mtime_extra = Fcb->Inode->i_mtime_extra;
        alias->Inode->i_ctime = Fcb->Inode->i_ctime;
        alias->Inode->i_ctime_extra = Fcb->Inode->i_ctime_extra;
        alias->Mcb->LastWriteTime = Fcb->Mcb->LastWriteTime;
        alias->Mcb->ChangeTime = Fcb->Mcb->ChangeTime;
    }
    for (i = 0; i < Guard->PathCount; ++i) {
        PEXT2_MCB path = Guard->Paths[i];
        path->Inode.i_mtime = Fcb->Inode->i_mtime;
        path->Inode.i_mtime_extra = Fcb->Inode->i_mtime_extra;
        path->Inode.i_ctime = Fcb->Inode->i_ctime;
        path->Inode.i_ctime_extra = Fcb->Inode->i_ctime_extra;
        path->LastWriteTime = Fcb->Mcb->LastWriteTime;
        path->ChangeTime = Fcb->Mcb->ChangeTime;
    }
}

/* Release after dropping the caller's MainResource. Ext2ReleaseFcb can take
 * FcbLock and must never invert that order against a concurrent close. */
VOID Ext4UnlockAliasWriteCaches(EXT4_ALIAS_CACHE_GUARD *Guard)
{
    ULONG i;
    if (!Guard) return;
    while (Guard->PagingLocked) {
        i = --Guard->PagingLocked;
        ExReleaseResourceLite(i ? &Guard->Aliases[i - 1]->PagingIoResource :
            &Guard->PagingSource->PagingIoResource);
    }
    while (Guard->Locked) ExReleaseResourceLite(&Guard->Aliases[--Guard->Locked]->MainResource);
}

VOID Ext4ReleaseAliasWriteCaches(EXT4_ALIAS_CACHE_GUARD *Guard)
{
    ULONG i;
    if (!Guard) return;
    Ext4UnlockAliasWriteCaches(Guard);
    for (i = 0; i < Guard->Count; ++i) Ext2ReleaseFcb(Guard->Aliases[i]);
    for (i = 0; i < Guard->PathCount; ++i) Ext2DerefMcb(Guard->Paths[i]);
    if (Guard->Aliases) Ext2FreePool(Guard->Aliases, 'gA4E');
    if (Guard->Paths) Ext2FreePool(Guard->Paths, 'gA4E');
    RtlZeroMemory(Guard, sizeof(*Guard));
}

NTSTATUS Ext4WriteMappedPages(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb)
{
    PIRP irp = Context->Irp;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    LARGE_INTEGER offset = stack->Parameters.Write.ByteOffset, now;
    ULONG requested = stack->Parameters.Write.Length, bytes, bs = Fcb->Vcb->BlockSize, count, i;
    ULONGLONG first, end, size;
    UCHAR *source, *images = NULL;
    EXT4_TX_BLOCK *rows = NULL;
    EXT4_VOLUME_TX *session;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN locked = FALSE;
    irp->IoStatus.Information = 0;
    if (!(irp->Flags & IRP_PAGING_IO) || stack->MinorFunction != IRP_MN_NORMAL ||
        offset.QuadPart < 0 || !Fcb->MappedTx) return STATUS_INVALID_DEVICE_REQUEST;
    if (!requested) return STATUS_SUCCESS;
    __try {
        ExAcquireResourceExclusiveLite(&Fcb->PagingIoResource, TRUE);
        locked = TRUE;
        session = Fcb->MappedTx;
        if (!session) { status = STATUS_VOLUME_DISMOUNTED; __leave; }
        size = Fcb->Inode->i_size;
        if ((ULONGLONG)offset.QuadPart >= size) {
            irp->IoStatus.Information = requested;
            __leave;
        }
        bytes = (ULONG)min((ULONGLONG)requested, size - offset.QuadPart);
        end = offset.QuadPart + bytes;
        first = (ULONGLONG)offset.QuadPart / bs;
        count = (ULONG)((end - 1) / bs - first + 1);
        source = Ext2GetUserBuffer(irp);
        if (!source) { status = STATUS_INVALID_USER_BUFFER; __leave; }
        rows = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * sizeof(*rows), 'pW4E');
        images = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * bs, 'pW4E');
        if (!rows || !images) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        for (i = 0; i < count; ++i) {
            ULONGLONG start = (first + i) * bs;
            ULONGLONG low = max((ULONGLONG)offset.QuadPart, start);
            ULONGLONG high = min(end, start + bs);
            status = Ext4AllocatedWriteBlock(Fcb->Inode, first + i, &rows[i].Home);
            if (!NT_SUCCESS(status)) __leave;
            if (!Ext4VolumeDataBlock(session, rows[i].Home)) { status = STATUS_FILE_CORRUPT_ERROR; __leave; }
            rows[i].Image = images + (SIZE_T)i * bs;
            status = Ext4ReadVolumeBlock(session, rows[i].Home, (PUCHAR)rows[i].Image);
            if (!NT_SUCCESS(status)) __leave;
            RtlCopyMemory((PUCHAR)rows[i].Image + low - start, source + low - offset.QuadPart, (SIZE_T)(high - low));
        }
        for (i = 1; i < count; ++i) {
            ULONG j = i;
            EXT4_TX_BLOCK row = rows[i];
            while (j && rows[j - 1].Home > row.Home) { rows[j] = rows[j - 1]; --j; }
            rows[j] = row;
        }
        status = Ext4WriteMappedBlocks(session, rows, count);
        if (!NT_SUCCESS(status)) __leave;
        KeQuerySystemTime(&now);
        InterlockedExchange64(&Fcb->MappedWriteTime, now.QuadPart);
        InterlockedExchange(&Fcb->MappedTimeDirty, 1);
        irp->IoStatus.Information = requested;
    } __finally {
        if (images) Ext2FreePool(images, 'pW4E');
        if (rows) Ext2FreePool(rows, 'pW4E');
        if (locked) ExReleaseResourceLite(&Fcb->PagingIoResource);
    }
    return status;
}

/* Flush has already submitted dirty pages without holding volume resources.
 * It now holds volume/file/paging resources exclusively, in that order. */
NTSTATUS Ext4FlushMappedTimes(PEXT2_FCB Fcb)
{
    EXT4_META_TX tx = {0};
    struct inode node;
    LARGE_INTEGER time, previous;
    NTSTATUS status;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->Vcb->MainResource));
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->PagingIoResource));
    if (!Fcb->MappedTimeDirty) return STATUS_SUCCESS;
    time.QuadPart = InterlockedCompareExchange64(&Fcb->MappedWriteTime, 0, 0);
    previous = Ext2GetInodeTime(Fcb->Inode->i_mtime, Fcb->Inode->i_mtime_extra);
    if (previous.QuadPart > time.QuadPart) time = previous;
    previous = Ext2GetInodeTime(Fcb->Inode->i_ctime, Fcb->Inode->i_ctime_extra);
    if (previous.QuadPart > time.QuadPart) time = previous;
    node = *Fcb->Inode;
    Ext2SetInodeTime(&time, &node.i_mtime, &node.i_mtime_extra);
    Ext2SetInodeTime(&time, &node.i_ctime, &node.i_ctime_extra);
    status = Ext4MetaTxInit(&tx, Fcb->Vcb, 1);
    if (NT_SUCCESS(status)) status = Ext4MetaTxInode(&tx, &node);
    if (NT_SUCCESS(status)) status = Ext4MetaTxCommit(&tx, NULL, 0);
    if (NT_SUCCESS(status)) {
        *Fcb->Inode = node;
        Fcb->Mcb->LastWriteTime = Fcb->Mcb->ChangeTime = time;
        InterlockedExchange(&Fcb->MappedTimeDirty, 0);
    }
    Ext4MetaTxDestroy(&tx);
    return status;
}

