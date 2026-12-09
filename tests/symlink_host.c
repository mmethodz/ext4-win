/* SPDX-License-Identifier: GPL-2.0-only
 * Production payload conversion and FSCTL formatting. Storage reads, pool
 * allocation, volume-name discovery and IRP completion are counted adapters.
 */
#include "ext2fs.h"
#include "ext4lookup.h"
#include "ext4open.h"

__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);

static const UCHAR *Payload;
static ULONG PayloadBytes, ShortRead, FailAllocation, Allocations, Outstanding, Reads;
static NTSTATUS ReadStatus, Completion;
static const WCHAR *VolumeName;
static const WCHAR *DeviceName;
static NTSTATUS VolumeStatus, DeviceStatus;
static ULONG FailedVolumeBuffer, SharedHolders, SharedAcquisitions, DeviceQueries;

PVOID Ext2AllocatePool(POOL_TYPE Type, SIZE_T Bytes, ULONG Tag)
{
    PVOID result;
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(Tag);
    ++Allocations;
    if (FailAllocation == Allocations) {
        return NULL;
    }
    result = HeapAlloc(GetProcessHeap(), 8, Bytes);
    if (result) {
        ++Outstanding;
    }
    return result;
}

VOID Ext2FreePool(PVOID Value, ULONG Tag)
{
    UNREFERENCED_PARAMETER(Tag);
    if (Value) {
        --Outstanding;
        HeapFree(GetProcessHeap(), 0, Value);
    }
}

NTSTATUS Ext2ReadSymlink(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb, PEXT2_MCB Mcb, PVOID Buffer,
                         ULONG Size, PULONG BytesRead)
{
    ULONG bytes = min(Size, PayloadBytes);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Vcb);
    UNREFERENCED_PARAMETER(Mcb);
    ++Reads;
    if (ShortRead && bytes) {
        --bytes;
    }
    memcpy(Buffer, Payload, bytes);
    if (BytesRead) {
        *BytesRead = bytes;
    }
    return ReadStatus;
}

static NTSTATUS HostVolumeName(PVOID Device, PUNICODE_STRING Name)
{
    ULONG bytes;
    UNREFERENCED_PARAMETER(Device);
    if (!NT_SUCCESS(VolumeStatus) && !FailedVolumeBuffer) {
        return VolumeStatus;
    }
    bytes = (ULONG)wcslen(VolumeName) * sizeof(WCHAR);
    Name->Buffer = Ext2AllocatePool(PagedPool, bytes + sizeof(WCHAR), 'NL2E');
    if (!Name->Buffer) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    memcpy(Name->Buffer, VolumeName, bytes + sizeof(WCHAR));
    Name->Length = (USHORT)bytes;
    Name->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
    return VolumeStatus;
}

static NTSTATUS HostDeviceName(PVOID Device, POBJECT_NAME_INFORMATION Name,
                               ULONG Capacity, PULONG Needed)
{
    ULONG bytes = (ULONG)wcslen(DeviceName) * sizeof(WCHAR);
    UNREFERENCED_PARAMETER(Device);
    ++DeviceQueries;
    if (!SharedHolders) {
        return STATUS_ACCESS_DENIED;
    }
    *Needed = sizeof(*Name) + bytes + sizeof(WCHAR);
    if (!NT_SUCCESS(DeviceStatus)) {
        return DeviceStatus;
    }
    if (!Name || Capacity < *Needed) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    Name->Name.Buffer = (PWCHAR)(Name + 1);
    Name->Name.Length = (USHORT)bytes;
    Name->Name.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
    memcpy(Name->Name.Buffer, DeviceName, bytes + sizeof(WCHAR));
    return STATUS_SUCCESS;
}

static BOOLEAN HostAcquireShared(PERESOURCE Resource, BOOLEAN Wait)
{
    UNREFERENCED_PARAMETER(Resource);
    UNREFERENCED_PARAMETER(Wait);
    ++SharedHolders;
    ++SharedAcquisitions;
    return TRUE;
}

static VOID HostReleaseShared(PERESOURCE Resource)
{
    UNREFERENCED_PARAMETER(Resource);
    --SharedHolders;
}

NTSTATUS Ext2CompleteIrpContext(PEXT2_IRP_CONTEXT Context, NTSTATUS Status)
{
    UNREFERENCED_PARAMETER(Context);
    Completion = Status;
    return Status;
}

NTSTATUS Ext2QueueRequest(PEXT2_IRP_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(Context);
    Completion = STATUS_PENDING;
    return STATUS_PENDING;
}

#define IoVolumeDeviceToDosName HostVolumeName
#define ObQueryNameString HostDeviceName
#define ExAcquireResourceSharedLite HostAcquireShared
#define ExReleaseResourceLite HostReleaseShared
#define ExAllocatePool2(Flags, Bytes, Tag) Ext2AllocatePool(PagedPool, Bytes, Tag)
#define ExFreePoolWithTag(Value, Tag) Ext2FreePool(Value, Tag)
#undef ExFreePool
#define ExFreePool(Value) Ext2FreePool(Value, 'NL2E')
#include "Ext4DecodeUtf8.inc"
#include "Ext4ReadSymlinkTarget.inc"
#include "reparse_handle.inc"
#include "reparse_volume.inc"
#include "Ext2GetReparsePoint.inc"

#undef IsExt2FsDevice
#define IsExt2FsDevice(Device) ((Device) == (PDEVICE_OBJECT)1)

static NTSTATUS HostMutationGate(PEXT2_IRP_CONTEXT IrpContext, ULONG FsControlCode)
{
    NTSTATUS Status;
#include "reparse_mutation_gate.inc"
    return STATUS_SUCCESS;
}

static VOID Setup(PEXT2_VCB Vcb, PEXT2_MCB Mcb, const UCHAR *Bytes, ULONG Length, ULONG Flags,
                  ULONGLONG Blocks, ULONGLONG AttributeBlock, ULONG BlockSize, ULONG Incompat)
{
    static EXT2_SUPER_BLOCK super;
    RtlZeroMemory(&super, sizeof(super));
    RtlZeroMemory(Vcb, sizeof(*Vcb));
    RtlZeroMemory(Mcb, sizeof(*Mcb));
    Vcb->SuperBlock = &super;
    Vcb->BlockSize = BlockSize;
    Vcb->Identifier.Type = EXT2VCB;
    Vcb->Identifier.Size = sizeof(*Vcb);
    Mcb->Identifier.Type = EXT2MCB;
    Mcb->Identifier.Size = sizeof(*Mcb);
    super.s_feature_incompat = Incompat;
    Mcb->Inode.i_mode = S_IFLNK | 0777;
    Mcb->Inode.i_size = Length;
    Mcb->Inode.i_flags = Flags;
    Mcb->Inode.i_blocks = Blocks;
    Mcb->Inode.i_file_acl = AttributeBlock;
    memcpy(Mcb->Inode.i_block, Bytes, min(Length, sizeof(Mcb->Inode.i_block)));
    Payload = Bytes;
    PayloadBytes = Length;
    Reads = Allocations = Outstanding = 0;
    Completion = STATUS_UNSUCCESSFUL;
    VolumeStatus = DeviceStatus = STATUS_SUCCESS;
    SharedHolders = SharedAcquisitions = DeviceQueries = FailedVolumeBuffer = 0;
    DeviceName = L"\\Device\\Ext4HostVolume";
}

NTSTATUS TestDecode(const UCHAR *Bytes, ULONG Length, ULONG Flags, ULONGLONG Blocks,
                    ULONGLONG AttributeBlock, ULONG BlockSize, ULONG Incompat, ULONG Short,
                    NTSTATUS StorageStatus, ULONG Fail, WCHAR *Result, ULONG Capacity,
                    ULONG *Metrics)
{
    EXT2_VCB vcb;
    EXT2_MCB mcb;
    UNICODE_STRING target = {0};
    NTSTATUS status;
    UCHAR saved[sizeof(mcb.Inode.i_block)];
    Setup(&vcb, &mcb, Bytes, Length, Flags, Blocks, AttributeBlock, BlockSize, Incompat);
    memcpy(saved, mcb.Inode.i_block, sizeof(saved));
    ShortRead = Short;
    ReadStatus = StorageStatus;
    FailAllocation = Fail;
    status = Ext4ReadSymlinkTarget(NULL, &vcb, &mcb, &target);
    Metrics[0] = target.Length;
    Metrics[1] = Reads;
    Metrics[2] = !memcmp(saved, mcb.Inode.i_block, sizeof(saved));
    if (target.Buffer) {
        if (target.Length <= Capacity) {
            memcpy(Result, target.Buffer, target.Length);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        Ext2FreePool(target.Buffer, 'NL2E');
    }
    Metrics[3] = Outstanding;
    return status;
}

NTSTATUS TestVolumeFallback(ULONG Scenario, NTSTATUS MountStatus, ULONG Fail,
                            WCHAR *Output, ULONG Capacity, ULONG *Metrics)
{
    EXT2_VCB vcb;
    EXT2_MCB mcb;
    UNICODE_STRING name = {0};
    NTSTATUS status;
    Setup(&vcb, &mcb, (const UCHAR *)"usr/bin", 7, 0, 0, 0, 4096, 0);
    VolumeName = L"R:";
    VolumeStatus = MountStatus;
    FailAllocation = Fail;
    vcb.Flags = VCB_MOUNTED;
    vcb.TemporaryLetter = 'R';
    vcb.TemporaryLetterHandle = (HANDLE)1;
    vcb.RealDevice = (PDEVICE_OBJECT)1;
    switch (Scenario) {
    case 1: vcb.Flags |= VCB_DEVICE_REMOVED; break;
    case 2: vcb.Flags = 0; break;
    case 3: vcb.Flags |= VCB_DISMOUNT_PENDING; break;
    case 4: vcb.TemporaryLetterHandle = NULL; break;
    case 5: vcb.TemporaryLetter = 0; break;
    case 6: vcb.TemporaryLetter = 'r'; break;
    case 7: vcb.RealDevice = NULL; break;
    case 8: DeviceName = L"\\??\\C:"; break;
    case 9: DeviceStatus = STATUS_IO_DEVICE_ERROR; break;
    case 10: FailedVolumeBuffer = TRUE; break;
    }
    status = Ext4ReparseVolumeName(&vcb, &name);
    Metrics[0] = name.Length;
    Metrics[1] = SharedHolders;
    Metrics[2] = SharedAcquisitions;
    Metrics[3] = DeviceQueries;
    if (name.Buffer) {
        if (name.Length <= Capacity) {
            memcpy(Output, name.Buffer, name.Length);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        Ext2FreePool(name.Buffer, 'NL2E');
    }
    Metrics[4] = Outstanding;
    return status;
}

NTSTATUS TestReparse(const UCHAR *Bytes, ULONG Length, ULONG Blocks, ULONG NoFollow,
                     const WCHAR *Volume, PVOID Output, ULONG Capacity, ULONG *Metrics)
{
    EXT2_VCB vcb;
    EXT2_MCB mcb;
    EXT2_FCB fcb = {0};
    EXT2_CCB ccb = {0};
    EXT2_IRP_CONTEXT context = {0};
    IRP irp = {0};
    IO_STACK_LOCATION stack = {0};
    FILE_OBJECT file = {0};
    NTSTATUS status;
    Setup(&vcb, &mcb, Bytes, Length, 0, Blocks, 0, 4096, 0);
    ShortRead = FailAllocation = 0;
    ReadStatus = STATUS_SUCCESS;
    VolumeName = Volume;
    if (!Volume) {
        VolumeName = L"R:";
        VolumeStatus = STATUS_NO_SUCH_FILE;
        vcb.Flags = VCB_MOUNTED;
        vcb.TemporaryLetter = 'R';
        vcb.TemporaryLetterHandle = (HANDLE)1;
        vcb.RealDevice = (PDEVICE_OBJECT)1;
    }
    fcb.Vcb = &vcb;
    fcb.Mcb = &mcb;
    context.Fcb = &fcb;
    context.Ccb = &ccb;
    context.Irp = &irp;
    fcb.Identifier.Type = EXT2FCB;
    fcb.Identifier.Size = sizeof(fcb);
    ccb.Identifier.Type = EXT2CCB;
    ccb.Identifier.Size = sizeof(ccb);
    context.FileObject = &file;
    file.FsContext = &fcb;
    file.FsContext2 = &ccb;
    switch (NoFollow >> 4) {
    case 1:
        context.Fcb = (PEXT2_FCB)&vcb;
        file.FsContext = &vcb;
        break;
    case 2:
        context.Fcb = NULL;
        context.Ccb = NULL;
        file.FsContext = file.FsContext2 = NULL;
        break;
    case 3:
        ccb.Identifier.Type = EXT2VCB;
        break;
    case 4:
        --fcb.Identifier.Size;
        break;
    case 5:
        file.FsContext = &vcb;
        break;
    case 6:
        context.FileObject = NULL;
        break;
    }
    if (NoFollow) {
        ccb.Flags = CCB_OPEN_REPARSE_POINT;
    }
    irp.Tail.Overlay.CurrentStackLocation = &stack;
    irp.AssociatedIrp.SystemBuffer = Output;
    stack.Parameters.FileSystemControl.OutputBufferLength = Capacity;
    irp.IoStatus.Information = 0xabcdef;
    status = Ext2GetReparsePoint(&context);
    Metrics[0] = (ULONG)irp.IoStatus.Information;
    Metrics[1] = Outstanding;
    Metrics[2] = Completion;
    return status;
}

NTSTATUS TestMutationHandle(ULONG Request, ULONG Kind, ULONG Mode, ULONG *Metrics)
{
    EXT2_VCB vcb;
    EXT2_MCB mcb;
    EXT2_FCB fcb = {0};
    EXT2_CCB ccb = {0};
    EXT2_IRP_CONTEXT context = {0};
    FILE_OBJECT file = {0};
    NTSTATUS status;
    Setup(&vcb, &mcb, (const UCHAR *)"usr/bin", 7, 0, 0, 0, 4096, 0);
    context.Fcb = &fcb;
    context.Ccb = &ccb;
    context.FileObject = &file;
    context.DeviceObject = (PDEVICE_OBJECT)(ULONG_PTR)(Kind == 2 ? 1 : 2);
    fcb.Vcb = &vcb;
    fcb.Mcb = &mcb;
    fcb.Identifier.Type = EXT2FCB;
    fcb.Identifier.Size = sizeof(fcb);
    ccb.Identifier.Type = EXT2CCB;
    ccb.Identifier.Size = sizeof(ccb);
    file.FsContext = &fcb;
    file.FsContext2 = &ccb;
    if (Kind == 1) {
        context.Fcb = (PEXT2_FCB)&vcb;
        file.FsContext = &vcb;
    }
    if (Kind == 2) {
        context.Fcb = NULL;
        context.Ccb = NULL;
        file.FsContext = file.FsContext2 = NULL;
    }
    if (Kind == 3) {
        ccb.Identifier.Type = EXT2VCB;
    }
    if (Mode == 1) {
        vcb.Flags |= VCB_READ_ONLY;
    }
    if (Mode == 2) {
        vcb.VolumeTx = (struct _EXT4_VOLUME_TX *)1;
    }
    status =
        HostMutationGate(&context, Request ? FSCTL_DELETE_REPARSE_POINT : FSCTL_SET_REPARSE_POINT);
    Metrics[0] = Completion;
    Metrics[1] = Reads;
    Metrics[2] = Allocations;
    return status;
}
