/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4atomic_io.h"
#include "ext4writemount.h"
#include "ext4write_cache.h"

typedef struct _EXT4_INTENT {
    LIST_ENTRY Link;
    PFILE_OBJECT Owner;
    EXT4_WRITE_REQUEST Identity;
    EXT4_WRITE_DIAGNOSTIC Diagnostic;
} EXT4_INTENT;

static LIST_ENTRY Intents = { &Intents, &Intents };
static EX_PUSH_LOCK IntentLock;
static const GUID LinuxData = {0x0fc63daf,0x8483,0x4772,{0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4}};
static const UCHAR ZeroId[16];

static BOOLEAN EqualId(const VOID *a, const VOID *b)
{
    return RtlCompareMemory(a, b, 16) == 16;
}

static NTSTATUS DeviceQuery(PDEVICE_OBJECT target, ULONG code, PVOID output, ULONG size)
{
    KEVENT event;
    IO_STATUS_BLOCK result = {0};
    PIRP irp;
    NTSTATUS status;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    irp = IoBuildDeviceIoControlRequest(code, target, NULL, 0, output, size, FALSE, &event, &result);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;
    IoGetNextIrpStackLocation(irp)->Flags |= SL_OVERRIDE_VERIFY_VOLUME;
    status = IoCallDriver(target, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = result.Status;
    }
    if (NT_SUCCESS(status) && result.Information < size) return STATUS_INFO_LENGTH_MISMATCH;
    return status;
}

static BOOLEAN GetIdentity(PDEVICE_OBJECT target, GUID *partition)
{
    PARTITION_INFORMATION_EX info = {0};
    NTSTATUS status = DeviceQuery(target, IOCTL_DISK_GET_PARTITION_INFO_EX, &info, sizeof(info));
    if (!NT_SUCCESS(status) || info.PartitionStyle != PARTITION_STYLE_GPT ||
        !EqualId(&info.Gpt.PartitionType,&LinuxData) || EqualId(&info.Gpt.PartitionId, ZeroId))
        return FALSE;
    *partition = info.Gpt.PartitionId;
    return TRUE;
}

static BOOLEAN Matches(const EXT4_WRITE_REQUEST *request, const GUID *partition, const UCHAR *uuid)
{
    return EqualId(&request->PartitionId, partition) &&
        (EqualId(request->ExpectedUuid, ZeroId) || EqualId(request->ExpectedUuid, uuid));
}

static EXT4_INTENT *FindOwner(PFILE_OBJECT owner)
{
    PLIST_ENTRY link;
    for (link = Intents.Flink; link != &Intents; link = link->Flink) {
        EXT4_INTENT *intent = CONTAINING_RECORD(link, EXT4_INTENT, Link);
        if (intent->Owner == owner) return intent;
    }
    return NULL;
}

NTSTATUS Ext4SetWriteRequest(PFILE_OBJECT owner, const EXT4_WRITE_REQUEST *request)
{
    EXT4_INTENT *intent, *old;
    if (!owner || !request || EqualId(&request->PartitionId, ZeroId)) return STATUS_INVALID_PARAMETER;
    intent = ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*intent), 'qW4E');
    if (!intent) return STATUS_INSUFFICIENT_RESOURCES;
    intent->Owner = owner;
    intent->Identity = *request;
    RtlZeroMemory(&intent->Diagnostic, sizeof(intent->Diagnostic));
    intent->Diagnostic.Version = 1;
    intent->Diagnostic.Phase = EXT4_DIAG_REQUESTED;
    intent->Diagnostic.PartitionId = request->PartitionId;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&IntentLock);
    old = FindOwner(owner);
    if (old) RemoveEntryList(&old->Link);
    InsertTailList(&Intents, &intent->Link);
    ExReleasePushLockExclusive(&IntentLock);
    KeLeaveCriticalRegion();
    if (old) ExFreePoolWithTag(old, 'qW4E');
    return STATUS_SUCCESS;
}

NTSTATUS Ext4GetWriteDiagnostic(PFILE_OBJECT owner, EXT4_WRITE_DIAGNOSTIC *diagnostic)
{
    EXT4_INTENT *intent;
    NTSTATUS status = STATUS_NOT_FOUND;
    if (!owner || !diagnostic) return STATUS_INVALID_PARAMETER;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&IntentLock);
    intent = FindOwner(owner);
    if (intent) {
        *diagnostic = intent->Diagnostic;
        status = STATUS_SUCCESS;
    }
    ExReleasePushLockShared(&IntentLock);
    KeLeaveCriticalRegion();
    return status;
}

VOID Ext4RecordWriteDiagnosticEx(PEXT2_VCB vcb, ULONG phase, NTSTATUS status,
    ULONGLONG offset, ULONG length, ULONG alignment, ULONG reason)
{
    EXT4_WRITE_DIAGNOSTIC diagnostic = {0};
    PLIST_ENTRY link;
    BOOLEAN empty;
    C_ASSERT(sizeof(EXT4_WRITE_DIAGNOSTIC) == 72);
    C_ASSERT(FIELD_OFFSET(EXT4_WRITE_DIAGNOSTIC, Reserved) == 28);
    if (!vcb || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&IntentLock);
    empty = IsListEmpty(&Intents);
    ExReleasePushLockShared(&IntentLock);
    KeLeaveCriticalRegion();
    if (empty || !GetIdentity(vcb->TargetDeviceObject, &diagnostic.PartitionId)) return;
    diagnostic.Version = 1;
    diagnostic.Phase = phase;
    diagnostic.Status = status;
    diagnostic.Reserved = reason;
    diagnostic.BlockBytes = phase == EXT4_DIAG_MOUNT_GEOMETRY ? length : vcb->BlockSize;
    diagnostic.SectorBytes = vcb->DiskGeometry.BytesPerSector;
    diagnostic.TransferBytes = phase == EXT4_DIAG_MOUNT_GEOMETRY ? 0 : length;
    diagnostic.AlignmentMask = alignment;
    diagnostic.ByteOffset = offset;
    diagnostic.PartitionOffset = vcb->PartitionInformation.StartingOffset.QuadPart;
    diagnostic.PartitionBytes = vcb->PartitionInformation.PartitionLength.QuadPart;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&IntentLock);
    for (link = Intents.Flink; link != &Intents; link = link->Flink) {
        EXT4_INTENT *intent = CONTAINING_RECORD(link, EXT4_INTENT, Link);
        EXT4_WRITE_DIAGNOSTIC *old = &intent->Diagnostic;
        if (!EqualId(&intent->Identity.PartitionId, &diagnostic.PartitionId)) continue;
        if (phase != EXT4_DIAG_COMPLETE && old->Status < 0 &&
            old->Phase >= EXT4_DIAG_ATOMIC_GEOMETRY && old->Phase <= EXT4_DIAG_ATOMIC_WRITE &&
            (phase < EXT4_DIAG_ATOMIC_GEOMETRY || phase > EXT4_DIAG_ATOMIC_WRITE))
            continue;
        *old = diagnostic;
    }
    ExReleasePushLockExclusive(&IntentLock);
    KeLeaveCriticalRegion();
}

VOID Ext4RecordWriteDiagnostic(PEXT2_VCB vcb, ULONG phase, NTSTATUS status,
    ULONGLONG offset, ULONG length, ULONG alignment)
{
    Ext4RecordWriteDiagnosticEx(vcb, phase, status, offset, length, alignment, EXT4_DIAG_REASON_NONE);
}

VOID Ext4ClearWriteRequest(PFILE_OBJECT owner)
{
    EXT4_INTENT *intent;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&IntentLock);
    intent = FindOwner(owner);
    if (intent) RemoveEntryList(&intent->Link);
    ExReleasePushLockExclusive(&IntentLock);
    KeLeaveCriticalRegion();
    if (intent) ExFreePoolWithTag(intent, 'qW4E');
}

BOOLEAN Ext4HasWriteRequest(PDEVICE_OBJECT target, const UCHAR *uuid)
{
    PLIST_ENTRY link;
    GUID partition;
    BOOLEAN found = FALSE;
    if (!target || !uuid) return FALSE;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&IntentLock);
    found = !IsListEmpty(&Intents);
    ExReleasePushLockShared(&IntentLock);
    KeLeaveCriticalRegion();
    if (!found || !GetIdentity(target, &partition)) return FALSE;
    found = FALSE;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&IntentLock);
    for (link = Intents.Flink; link != &Intents; link = link->Flink) {
        EXT4_INTENT *intent = CONTAINING_RECORD(link, EXT4_INTENT, Link);
        if (Matches(&intent->Identity, &partition, uuid)) { found = TRUE; break; }
    }
    ExReleasePushLockShared(&IntentLock);
    KeLeaveCriticalRegion();
    return found && NT_SUCCESS(DeviceQuery(target, IOCTL_DISK_IS_WRITABLE, NULL, 0));
}

NTSTATUS Ext4BeginVolumeWrites(PEXT2_VCB vcb, PFILE_OBJECT owner, const EXT4_WRITE_REQUEST *request)
{
    NTSTATUS status;
    GUID partition;
    Ext4RecordWriteDiagnostic(vcb, EXT4_DIAG_JOURNAL_START, STATUS_SUCCESS, 0, 0, 0);
    ExAcquireResourceExclusiveLite(&vcb->MainResource, TRUE);
    if (!IsMounted(vcb) || IsDispending(vcb) || FlagOn(vcb->Flags, VCB_DEVICE_REMOVED))
        status = STATUS_VOLUME_DISMOUNTED;
    else if (!owner || owner != vcb->LockFile || !FlagOn(vcb->Flags, VCB_VOLUME_LOCKED))
        status = STATUS_ACCESS_DENIED;
    else if (!vcb->Codepage.PageTable || strcmp(vcb->Codepage.PageTable->charset, "utf8") != 0)
        status = STATUS_NOT_SUPPORTED;
    else if (!GetIdentity(vcb->TargetDeviceObject, &partition) ||
             !Matches(request, &partition, vcb->SuperBlock->s_uuid))
        status = STATUS_WRONG_VOLUME;
    else if (!NT_SUCCESS(status = DeviceQuery(vcb->TargetDeviceObject, IOCTL_DISK_IS_WRITABLE, NULL, 0))) {
        /* Preserve the storage stack's write protection or media error. */
    } else if (vcb->VolumeTx)
        status = Ext4FlushVolumeTx(vcb->VolumeTx);
    else {
        status = Ext4PrepareAtomicWrites(vcb);
        if (NT_SUCCESS(status)) status = Ext4StartVolumeTx(vcb, &vcb->VolumeTx);
    }
    ExReleaseResourceLite(&vcb->MainResource);
    Ext4RecordWriteDiagnostic(vcb, NT_SUCCESS(status) ? EXT4_DIAG_COMPLETE : EXT4_DIAG_JOURNAL_START,
        status, 0, 0, 0);
    return status;
}

static NTSTATUS FlushVolumeStreams(PEXT2_VCB vcb, BOOLEAN RetireUnused)
{
    PEXT2_FCB *files = NULL;
    PLIST_ENTRY link;
    ULONG count = 0, i = 0;
    NTSTATUS status = STATUS_SUCCESS;
    if (ExIsResourceAcquiredExclusiveLite(&vcb->MainResource) ||
        ExIsResourceAcquiredSharedLite(&vcb->MainResource)) return STATUS_CANT_WAIT;
    __try {
        ExAcquireResourceSharedLite(&vcb->FcbLock, TRUE);
        __try {
            for (link = vcb->FcbList.Flink; link != &vcb->FcbList; link = link->Flink) ++count;
            if (count) {
                files = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * sizeof(*files), 'dW4E');
                if (!files) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
                for (link = vcb->FcbList.Flink; link != &vcb->FcbList; link = link->Flink) {
                    files[i] = CONTAINING_RECORD(link, EXT2_FCB, Next);
                    Ext2ReferXcb(&files[i]->ReferenceCount);
                    ++i;
                }
            }
        } __finally { ExReleaseResourceLite(&vcb->FcbLock); }
        if (!NT_SUCCESS(status)) __leave;
        for (i = 0; i < count; ++i) {
            if (!files[i]->MappedTx && !files[i]->MappedTimeDirty) continue;
            NTSTATUS fileStatus = Ext4FlushFileWrites(files[i],
                FlagOn(vcb->Flags, VCB_TX_DRAINING) != 0 || (RetireUnused && !files[i]->OpenHandleCount));
            if (NT_SUCCESS(status) && !NT_SUCCESS(fileStatus)) status = fileStatus;
        }
        ExAcquireResourceSharedLite(&vcb->MainResource, TRUE);
        __try {
            if (FlagOn(vcb->Flags, VCB_DEVICE_REMOVED)) status = STATUS_DEVICE_REMOVED;
            else if (vcb->VolumeTx && NT_SUCCESS(status)) status = Ext4FlushVolumeTx(vcb->VolumeTx);
        } __finally { ExReleaseResourceLite(&vcb->MainResource); }
    } __finally {
        if (files) {
            for (i = 0; i < count; ++i) Ext2ReleaseFcb(files[i]);
            Ext2FreePool(files, 'dW4E');
        }
    }
    return status;
}

NTSTATUS Ext4FlushVolumeWrites(PEXT2_VCB vcb)
{
    return FlushVolumeStreams(vcb, FALSE);
}

NTSTATUS Ext4ReapMappedStreams(PEXT2_VCB vcb)
{
    return FlushVolumeStreams(vcb, TRUE);
}

NTSTATUS Ext4FlushFileWrites(PEXT2_FCB fcb, BOOLEAN DetachMappedStream)
{
    PEXT2_VCB vcb = fcb->Vcb;
    IO_STATUS_BLOCK result = {0};
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN volumeLocked = FALSE, fileLocked = FALSE, pagingLocked = FALSE;
    if (ExIsResourceAcquiredExclusiveLite(&vcb->MainResource) ||
        ExIsResourceAcquiredSharedLite(&vcb->MainResource) ||
        ExIsResourceAcquiredExclusiveLite(&fcb->MainResource) ||
        ExIsResourceAcquiredSharedLite(&fcb->MainResource) ||
        ExIsResourceAcquiredExclusiveLite(&fcb->PagingIoResource) ||
        ExIsResourceAcquiredSharedLite(&fcb->PagingIoResource)) return STATUS_CANT_WAIT;
    __try {
        /* MM may issue paging I/O and take the paging resource while flushing.
         * The caller's FCB reference keeps the stream alive across this call. */
        if (!IsDirectory(fcb) && fcb->SectionObject.DataSectionObject) {
            __try { CcFlushCache(&fcb->SectionObject, NULL, 0, &result); }
            __except (EXCEPTION_EXECUTE_HANDLER) { result.Status = GetExceptionCode(); }
            if (!NT_SUCCESS(result.Status)) { status = result.Status; __leave; }
        }
        ExAcquireResourceExclusiveLite(&vcb->MainResource, TRUE); volumeLocked = TRUE;
        ExAcquireResourceExclusiveLite(&fcb->MainResource, TRUE); fileLocked = TRUE;
        ExAcquireResourceExclusiveLite(&fcb->PagingIoResource, TRUE); pagingLocked = TRUE;
        if (FlagOn(vcb->Flags, VCB_DEVICE_REMOVED)) { status = STATUS_DEVICE_REMOVED; __leave; }
        if (!vcb->VolumeTx) {
            status = (fcb->MappedTx || fcb->MappedTimeDirty) ? STATUS_VOLUME_DISMOUNTED : STATUS_SUCCESS;
            __leave;
        }
        if (fcb->MappedTx && fcb->MappedTx != vcb->VolumeTx) { status = STATUS_VOLUME_DISMOUNTED; __leave; }
        status = Ext4FlushMappedTimes(fcb);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4FlushVolumeTx(vcb->VolumeTx);
        if (!NT_SUCCESS(status)) __leave;
        if (DetachMappedStream && fcb->MappedTx) {
            if (!MmCanFileBeTruncated(&fcb->SectionObject, NULL)) { status = STATUS_USER_MAPPED_FILE; __leave; }
            Ext4ReleaseMappedSession(fcb);
        }
    } __finally {
        if (pagingLocked) ExReleaseResourceLite(&fcb->PagingIoResource);
        if (fileLocked) ExReleaseResourceLite(&fcb->MainResource);
        if (volumeLocked) ExReleaseResourceLite(&vcb->MainResource);
    }
    return status;
}

NTSTATUS Ext4EndVolumeWrites(PEXT2_VCB vcb)
{
    NTSTATUS status = STATUS_SUCCESS;
    if (ExIsResourceAcquiredExclusiveLite(&vcb->MainResource) ||
        ExIsResourceAcquiredSharedLite(&vcb->MainResource)) return STATUS_CANT_WAIT;
    ExAcquireResourceExclusiveLite(&vcb->MainResource, TRUE);
    if (FlagOn(vcb->Flags, VCB_TX_DRAINING)) {
        ExReleaseResourceLite(&vcb->MainResource);
        return STATUS_DEVICE_BUSY;
    }
    if (!vcb->VolumeTx) { ExReleaseResourceLite(&vcb->MainResource); return STATUS_SUCCESS; }
    SetLongFlag(vcb->Flags, VCB_TX_DRAINING);
    ExReleaseResourceLite(&vcb->MainResource);
    __try { status = Ext4FlushVolumeWrites(vcb); }
    __except (EXCEPTION_EXECUTE_HANDLER) { status = GetExceptionCode(); }
    ExAcquireResourceExclusiveLite(&vcb->MainResource, TRUE);
    if (vcb->VolumeTx && NT_SUCCESS(status)) {
        status = FlagOn(vcb->Flags, VCB_DEVICE_REMOVED) ? STATUS_DEVICE_REMOVED :
            Ext4FinishVolumeTx(vcb->VolumeTx);
        if (NT_SUCCESS(status)) {
            Ext4DestroyVolumeTx(vcb->VolumeTx);
            vcb->VolumeTx = NULL;
        }
    }
    ClearLongFlag(vcb->Flags, VCB_TX_DRAINING);
    ExReleaseResourceLite(&vcb->MainResource);
    return status;
}
