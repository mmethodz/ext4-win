/* SPDX-License-Identifier: GPL-2.0-only
 * The production IRP dispatcher with downstream request handlers replaced by
 * a counted host function. No device or installed driver is accessed.
 */
#include "ext2fs.h"

static ULONG Handled;
static NTSTATUS Completed;

static NTSTATUS HostRequest(PEXT2_IRP_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(Context);
    ++Handled;
    return STATUS_SUCCESS;
}

NTSTATUS Ext2CompleteIrpContext(PEXT2_IRP_CONTEXT Context, NTSTATUS Status)
{
    UNREFERENCED_PARAMETER(Context);
    Completed = Status;
    return Status;
}

#undef IsExt2FsDevice
#define IsExt2FsDevice(Device) FALSE
#define Ext2Create HostRequest
#define Ext2Close HostRequest
#define Ext2Read HostRequest
#define Ext2Write HostRequest
#define Ext2Flush HostRequest
#define Ext2QueryFileInformation HostRequest
#define Ext2SetFileInformation HostRequest
#define Ext2QueryVolumeInformation HostRequest
#define Ext2SetVolumeInformation HostRequest
#define Ext2DirectoryControl HostRequest
#define Ext2FileSystemControl HostRequest
#define Ext2DeviceControl HostRequest
#define Ext2LockControl HostRequest
#define Ext2Cleanup HostRequest
#define Ext2ShutDown HostRequest
#define Ext2QueryEa HostRequest
#define Ext2SetEa HostRequest
#define Ext2Pnp HostRequest
#include "dispatch_request.inc"

NTSTATUS TestDispatch(ULONG Control, ULONG Public, ULONG *Metrics)
{
    EXT2_IRP_CONTEXT context = {0};
    EXT2_CCB ccb = {0};
    IRP irp = {0};
    IO_STACK_LOCATION stack = {0};
    NTSTATUS status;

    ccb.Identifier.Type = EXT2CCB;
    ccb.Identifier.Size = sizeof(ccb);
    ccb.Flags = Public ? CCB_PUBLIC_READER : 0;
    context.Identifier.Type = EXT2ICX;
    context.Identifier.Size = sizeof(context);
    context.Ccb = &ccb;
    context.Irp = &irp;
    context.MajorFunction = IRP_MJ_FILE_SYSTEM_CONTROL;
    irp.Tail.Overlay.CurrentStackLocation = &stack;
    stack.MajorFunction = IRP_MJ_FILE_SYSTEM_CONTROL;
    stack.MinorFunction = IRP_MN_USER_FS_REQUEST;
    stack.Parameters.FileSystemControl.FsControlCode = Control;
    Handled = 0;
    Completed = STATUS_PENDING;
    status = Ext2DispatchRequest(&context);
    Metrics[0] = Handled;
    Metrics[1] = Completed;
    return status;
}
