/* Execute the production file-information query with RAM-only FCBs. Directory
 * target classification is a separate mock covered by directory_query_host. */
#include "ext2fs.h"

static BOOLEAN HostAcquire(PERESOURCE resource, BOOLEAN wait)
{
    return TRUE;
}

static VOID HostRelease(PERESOURCE resource)
{
}
#undef ExAcquireResourceSharedLite
#undef ExReleaseResourceLite
#define ExAcquireResourceSharedLite HostAcquire
#define ExReleaseResourceLite HostRelease
#include HOST_INFORMATION_SOURCE

static ULONG HintCalls;
static BOOLEAN DirectoryHint;
static EXT2_GLOBAL Global;
PEXT2_GLOBAL Ext2Global = &Global;

NTSTATUS Ext2QueueRequest(PEXT2_IRP_CONTEXT context)
{
    return STATUS_PENDING;
}

NTSTATUS Ext2CompleteIrpContext(PEXT2_IRP_CONTEXT context, NTSTATUS status)
{
    context->Irp->IoStatus.Status = status;
    return status;
}

NTSTATUS Ext2WinntError(int error)
{
    return STATUS_NOT_SUPPORTED;
}

int ext4_fs_get_xattr_ref(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb,
    PEXT2_MCB mcb, struct ext4_xattr_ref *ref)
{
    return -1;
}

int ext4_fs_put_xattr_ref(struct ext4_xattr_ref *ref)
{
    return 0;
}

void ext4_fs_xattr_iterate(struct ext4_xattr_ref *ref,
    int (*iter)(struct ext4_xattr_ref *, struct ext4_xattr_item *, BOOL))
{
}

BOOLEAN Ext4SymlinkDirectoryForHandle(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb,
    PEXT2_CCB ccb, PEXT2_MCB parent, PUNICODE_STRING name, PEXT2_MCB *mcb)
{
    ++HintCalls;
    return DirectoryHint;
}

__declspec(dllexport) NTSTATUS HostSymlinkInformation(ULONG kind, BOOLEAN nofollow,
    BOOLEAN directory, PVOID buffer, ULONG length, PULONG actual, PULONG calls)
{
    EXT2_VCB vcb = {0};
    EXT2_MCB node = {0};
    EXT2_MCB alias = {0};
    EXT2_FCB fcb = {0};
    EXT2_CCB ccb = {0};
    EXT2_IRP_CONTEXT context = {0};
    DEVICE_OBJECT device = {0};
    FILE_OBJECT file = {0};
    IRP irp = {0};
    IO_STACK_LOCATION stack = {0};
    NTSTATUS status;
    HintCalls = 0;
    DirectoryHint = directory;
    node.Inode.i_mode = nofollow ? S_IFLNK | 0777 : S_IFREG | 0644;
    if (!nofollow && directory) {
        node.Inode.i_mode = S_IFDIR | 0755;
    }
    node.Inode.i_size = nofollow ? 7 : 123456;
    node.Inode.i_blocks = nofollow ? 0 : 16;
    node.Inode.i_nlink = nofollow ? 1 : 3;
    node.Inode.i_ino = nofollow ? 70 : 900;
    node.FileAttr = nofollow ? FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY :
        (directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL);
    node.CreationTime.QuadPart = nofollow ? 100 : 200;
    node.LastWriteTime.QuadPart = nofollow ? 101 : 201;
    RtlInitUnicodeString(&node.FullName, nofollow ? L"\\bin" : L"\\usr\\bin");
    RtlInitUnicodeString(&node.ShortName, L"bin");
    alias.Inode.i_mode = S_IFLNK | 0777;
    alias.FileAttr = FILE_ATTRIBUTE_REPARSE_POINT;
    alias.CreationTime.QuadPart = 100;
    RtlInitUnicodeString(&alias.FullName, L"\\bin");
    RtlInitUnicodeString(&alias.ShortName, L"bin");
    if (!nofollow) {
        ccb.SymLink = &alias;
    }
    ccb.Identifier.Type = EXT2CCB;
    ccb.Identifier.Size = sizeof(ccb);
    ccb.OpenRole = EXT2_ROLE_PUBLIC;
    ccb.OpenIds.Uid = ccb.OpenIds.Gid = 1000;
    vcb.Flags = VCB_MOUNTED | VCB_READ_ONLY;
    fcb.Identifier.Type = EXT2FCB;
    fcb.Identifier.Size = sizeof(fcb);
    fcb.Vcb = &vcb;
    fcb.Mcb = &node;
    fcb.Inode = &node.Inode;
    fcb.Header.FileSize.QuadPart = node.Inode.i_size;
    fcb.Header.AllocationSize.QuadPart = 131072;
    file.FsContext = &fcb;
    file.FsContext2 = &ccb;
    context.Identifier.Type = EXT2ICX;
    context.Identifier.Size = sizeof(context);
    context.DeviceObject = &device;
    context.FileObject = &file;
    context.Irp = &irp;
    context.Fcb = &fcb;
    context.Ccb = &ccb;
    context.Flags = IRP_CONTEXT_FLAG_WAIT;
    irp.Tail.Overlay.CurrentStackLocation = &stack;
    irp.AssociatedIrp.SystemBuffer = buffer;
    stack.Parameters.QueryFile.FileInformationClass = kind;
    stack.Parameters.QueryFile.Length = length;
    status = Ext2QueryFileInformation(&context);
    *actual = (ULONG)irp.IoStatus.Information;
    *calls = HintCalls;
    return status;
}
