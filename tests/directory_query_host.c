/* Host-only bridge: execute the real directory enumerator with deterministic
 * in-memory directory blocks and inode/kernel-service mocks. Never load a driver. */
#include "ext2fs.h"
#include <stdlib.h>

static BOOLEAN HostAcquire(PERESOURCE resource, BOOLEAN wait) { return TRUE; }
static VOID HostRelease(PERESOURCE resource) { }
static int HostUnusedService() { return 0; }
static BOOLEAN HostWildcards(PUNICODE_STRING value) {
    USHORT i;
    for (i = 0; i < value->Length / 2; ++i)
        if (value->Buffer[i] == L'*' || value->Buffer[i] == L'?') return TRUE;
    return FALSE;
}
static BOOLEAN HostMatch(PUNICODE_STRING pattern, PUNICODE_STRING name, BOOLEAN ignore, PWCH upcase) {
    if (pattern->Length == 2 && pattern->Buffer[0] == L'*') return TRUE;
    return RtlCompareUnicodeString(pattern, name, TRUE) == 0;
}
#undef ExAcquireResourceSharedLite
#undef ExReleaseResourceLite
#define ExAcquireResourceSharedLite HostAcquire
#define ExAcquireResourceExclusiveLite HostAcquire
#define ExReleaseResourceLite HostRelease
#define FsRtlDoesNameContainWildCards HostWildcards
#define FsRtlIsNameInExpression HostMatch
#define FsRtlNotifyFullChangeDirectory HostUnusedService
#define FsRtlNotifyFullReportChange HostUnusedService
#define ext3_is_dir_empty HostUnusedService
static int HostDxRead(struct file *filp, filldir_t filldir, void *context);
#define ext3_dx_readdir HostDxRead
/* Index traversal is mocked so routing/failure behavior can be tested too;
 * actual htree navigation and real scheduling need independent guest tests. */
#ifndef HOST_DIRCTL_SOURCE
#define HOST_DIRCTL_SOURCE "../Ext4Fsd/dirctl.c"
#endif
#include HOST_DIRCTL_SOURCE

static EXT2_GLOBAL Global;
PEXT2_GLOBAL Ext2Global = &Global;
static EXT2_VCB Vcb;
static EXT2_MCB Mcb;
static EXT2_FCB Fcb;
static EXT2_CCB Ccb;
static EXT2_IRP_CONTEXT Context;
static DEVICE_OBJECT Device;
static FILE_OBJECT File;
static IRP Irp;
static IO_STACK_LOCATION Stack;
static EXT2_SUPER_BLOCK Super;
static const UCHAR *Image;
static ULONG ImageBytes, Fetches, FetchBytes, ShortRead, FailRead, InodeLoads, Lookups, Allocations, Decodes;
static struct inode Inodes[8192];
static EXT2_MCB LinkEntries[8], LinkTargets[8];
static ULONG LinkNumbers[8], LinkStatuses[8];
static BOOLEAN LinkCached[8];
static ULONG LinkCalls, LinkLastUid, LinkLastGid, LinkLastRole;
static EXT2_FILLDIR_CONTEXT Fill;
static ULONG DxCalls;
static int DxResult;
static ULONG DxReleases, DxRefills;
static const char *DxName = "indexed";
static ULONG FailedInode;
void unlock_buffer(struct buffer_head *buffer) { }
void __lock_buffer(struct buffer_head *buffer) { }
static int HostDxRead(struct file *filp, filldir_t filldir, void *context) {
    ++DxCalls;
    if (DxResult) return DxResult;
    /* A minimal per-handle cached name models the lifetime which QueryDirectory
     * must explicitly end on restart. Actual htree navigation remains separate. */
    if (!filp->private_data) {
        filp->private_data = (PVOID)DxName;
        ++DxRefills;
    }
    if (!filldir(context, filp->private_data, (int)strlen(filp->private_data), 0x12340000, 20, 1))
        filp->f_pos = 0x12340001;
    return 0;
}
int ext3_release_dir(struct inode *inode, struct file *filp) {
    if (filp->private_data) { ++DxReleases; filp->private_data = NULL; }
    return 0;
}

PVOID Ext2AllocatePool(POOL_TYPE type, SIZE_T bytes, ULONG tag) { ++Allocations; return malloc(bytes); }
VOID Ext2FreePool(PVOID memory, ULONG tag) { free(memory); }
PVOID Ext2GetUserBuffer(PIRP irp) { return irp->UserBuffer; }
NTSTATUS Ext2LockUserBuffer(PIRP irp, ULONG length, LOCK_OPERATION operation) { return STATUS_SUCCESS; }
NTSTATUS Ext2QueueRequest(PEXT2_IRP_CONTEXT context) { return STATUS_PENDING; }
NTSTATUS Ext2CompleteIrpContext(PEXT2_IRP_CONTEXT context, NTSTATUS status) {
    context->Irp->IoStatus.Status = status; return status;
}
static int HostLinkSlot(PUNICODE_STRING name) {
    ULONG offset = 0, index, number;
    while (offset + 8 <= ImageBytes) {
        const EXT2_DIR_ENTRY2 *entry = (const EXT2_DIR_ENTRY2 *)(Image + offset);
        ULONG length = entry->name_len, step = entry->rec_len;
        if (step < 8 || step > ImageBytes - offset) break;
        if (length * sizeof(WCHAR) == name->Length && length <= step - 8) {
            for (index = 0; index < length; ++index)
                if ((UCHAR)entry->name[index] != name->Buffer[index]) break;
            if (index == length) {
                number = entry->inode;
                for (index = 0; index < 8; ++index)
                    if (LinkNumbers[index] == number) return (int)index;
            }
        }
        offset += step;
    }
    return -1;
}
PEXT2_MCB Ext2SearchMcb(PEXT2_VCB vcb, PEXT2_MCB parent, PUNICODE_STRING name) {
    int slot;
    ++Lookups; slot = HostLinkSlot(name);
    if (slot < 0 || !LinkCached[slot]) return NULL;
    Ext2ReferMcb((&LinkEntries[slot])); return &LinkEntries[slot];
}
NTSTATUS Ext2FollowLink(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb, PEXT2_MCB parent, PEXT2_MCB mcb, ULONG depth) {
    return STATUS_NOT_SUPPORTED;
}
NTSTATUS Ext2LookupFile(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb, PUNICODE_STRING name,
                        PEXT2_MCB parent, PEXT2_MCB *mcb, ULONG depth) {
    int slot = HostLinkSlot(name);
    *mcb = NULL;
    if (slot < 0 || !(depth & EXT2_LOOKUP_NOT_FOLLOW)) return STATUS_NOT_SUPPORTED;
    *mcb = &LinkEntries[slot]; Ext2ReferMcb((*mcb)); return STATUS_SUCCESS;
}
NTSTATUS Ext4ResolveSymlink(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb, PEXT2_MCB parent,
                            PEXT2_MCB mcb, ULONG depth, PEXT2_MCB *target) {
    ULONG slot;
    ++LinkCalls;
    LinkLastUid = context->ReaderIds.Uid; LinkLastGid = context->ReaderIds.Gid;
    LinkLastRole = Ext2IsPublicOpen(context) ? EXT2_ROLE_PUBLIC : EXT2_ROLE_ROOT;
    *target = NULL;
    for (slot = 0; slot < 8; ++slot) if (LinkNumbers[slot] == mcb->Inode.i_ino) {
        if (!NT_SUCCESS(LinkStatuses[slot])) return LinkStatuses[slot];
        *target = &LinkTargets[slot]; Ext2ReferMcb((*target)); return STATUS_SUCCESS;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}
BOOLEAN Ext2IsSpecialSystemFile(PUNICODE_STRING name, BOOLEAN directory) { return FALSE; }
int Ext2CheckInodeAccess(PEXT2_VCB vcb, struct inode *inode, int attempt) { return (inode->i_mode & 0200) != 0; }
BOOLEAN Ext2ReaderAllowed(PEXT2_IRP_CONTEXT context, struct inode *inode, ULONG required) {
    ULONG bits = inode->i_mode;
    if (context->ReaderIds.Uid != EXT4CTL_NO_ID) {
        if (context->ReaderIds.Uid == inode->i_uid) bits >>= 6;
        else if (context->ReaderIds.Gid == inode->i_gid) bits >>= 3;
        else bits &= bits >> 3;
    }
    return (bits & required) == required;
}
BOOLEAN Ext2LoadInode(PEXT2_VCB vcb, struct inode *inode) {
    ULONG number = inode->i_ino;
    ++InodeLoads;
    if (number == FailedInode || number >= 8192 || !Inodes[number].i_mode) return FALSE;
    *inode = Inodes[number]; inode->i_ino = number; inode->i_sb = &vcb->sb; return TRUE;
}
LARGE_INTEGER Ext2GetInodeTime(ULONG seconds, ULONG extra) {
    LARGE_INTEGER result; result.QuadPart = 116444736000000000LL + (LONGLONG)seconds * 10000000; return result;
}
ULONG Ext2OEMToUnicodeSize(PEXT2_VCB vcb, PANSI_STRING name) { return name->Length * 2; }
NTSTATUS Ext2OEMToUnicode(PEXT2_VCB vcb, PUNICODE_STRING out, POEM_STRING name) {
    USHORT i;
    ++Decodes;
    if (out->MaximumLength < name->Length * 2) return STATUS_BUFFER_TOO_SMALL;
    for (i = 0; i < name->Length; ++i) out->Buffer[i] = (UCHAR)name->Buffer[i];
    out->Length = name->Length * 2; return STATUS_SUCCESS;
}
NTSTATUS Ext2ReadInode(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb, PEXT2_MCB mcb,
                       ULONGLONG offset, PVOID buffer, ULONG bytes, BOOLEAN direct, PULONG actual) {
    ULONG count;
    ++Fetches; FetchBytes += bytes; *actual = 0;
    if (FailRead) return STATUS_IO_DEVICE_ERROR;
    if (offset > ImageBytes) return STATUS_END_OF_FILE;
    count = min(bytes, ImageBytes - (ULONG)offset);
    if (ShortRead && count) --count;
    RtlCopyMemory(buffer, Image + (ULONG)offset, count); *actual = count; return STATUS_SUCCESS;
}

__declspec(dllexport) VOID HostDirectoryReset(const UCHAR *image, ULONG bytes, ULONG blockBytes, BOOLEAN root) {
    if (Ccb.DirectorySearchPattern.Buffer) free(Ccb.DirectorySearchPattern.Buffer);
    RtlZeroMemory(&Vcb, sizeof(Vcb)); RtlZeroMemory(&Mcb, sizeof(Mcb));
    RtlZeroMemory(&Fcb, sizeof(Fcb)); RtlZeroMemory(&Ccb, sizeof(Ccb));
    RtlZeroMemory(&Context, sizeof(Context)); RtlZeroMemory(&Device, sizeof(Device));
    RtlZeroMemory(&File, sizeof(File)); RtlZeroMemory(&Irp, sizeof(Irp));
    RtlZeroMemory(&Stack, sizeof(Stack)); RtlZeroMemory(&Super, sizeof(Super));
    RtlZeroMemory(Inodes, sizeof(Inodes));
    RtlZeroMemory(LinkEntries, sizeof(LinkEntries)); RtlZeroMemory(LinkTargets, sizeof(LinkTargets));
    RtlZeroMemory(LinkNumbers, sizeof(LinkNumbers)); RtlZeroMemory(LinkCached, sizeof(LinkCached));
    RtlZeroMemory(LinkStatuses, sizeof(LinkStatuses));
    LinkCalls = LinkLastUid = LinkLastGid = LinkLastRole = 0;
    Image = image; ImageBytes = bytes; Fetches = FetchBytes = ShortRead = FailRead = InodeLoads = 0;
    Lookups = Allocations = Decodes = 0;
    DxCalls = DxReleases = DxRefills = 0; DxResult = 0; DxName = "indexed";
    FailedInode = 0;
    Super.s_inodes_count = 8191; Vcb.SuperBlock = &Super; Vcb.BlockSize = blockBytes;
    Vcb.sb.s_fs_info = &Vcb.sbi; Vcb.sbi.s_es = (struct ext4_super_block *)&Super;
    Vcb.sb.s_blocksize = blockBytes; Vcb.sb.s_blocksize_bits = blockBytes == 4096 ? 12 : blockBytes == 2048 ? 11 : 10;
    Vcb.Flags = VCB_MOUNTED; Vcb.Identifier.Type = EXT2VCB; Vcb.Identifier.Size = sizeof(Vcb);
    Mcb.Inode.i_ino = root ? EXT2_ROOT_INO : 11; Mcb.Inode.i_size = bytes;
    Mcb.Inode.i_mode = S_IFDIR | 0755; Mcb.Inode.i_sb = &Vcb.sb; Mcb.FileAttr = FILE_ATTRIBUTE_DIRECTORY;
    Fcb.Mcb = &Mcb; Fcb.Inode = &Mcb.Inode; Fcb.Vcb = &Vcb; Fcb.Identifier.Type = EXT2FCB; Fcb.Identifier.Size = sizeof(Fcb);
    Ccb.Identifier.Type = EXT2CCB; Ccb.Identifier.Size = sizeof(Ccb); Ccb.Flags = CCB_PUBLIC_READER;
    Ccb.OpenRole = EXT2_ROLE_PUBLIC; Ccb.OpenIds.Uid = 1000; Ccb.OpenIds.Gid = 100;
    Device.DeviceExtension = &Vcb; File.FsContext = &Fcb; File.FsContext2 = &Ccb;
    Context.Identifier.Type = EXT2ICX; Context.Identifier.Size = sizeof(Context);
    Context.DeviceObject = &Device; Context.FileObject = &File; Context.Irp = &Irp;
    Context.Fcb = &Fcb; Context.Ccb = &Ccb; Context.Flags = IRP_CONTEXT_FLAG_WAIT;
    Irp.Tail.Overlay.CurrentStackLocation = &Stack;
}
__declspec(dllexport) VOID HostDirectoryInode(ULONG number, ULONGLONG size, ULONG mode) {
    if (number < 8192) {
        Inodes[number].i_size = size; Inodes[number].i_mode = mode;
        Inodes[number].i_blocks = ((size + 4095) / 4096) * 8;
    }
}
__declspec(dllexport) VOID HostDirectoryBlocks(ULONG number, ULONGLONG sectors) {
    if (number < 8192) Inodes[number].i_blocks = sectors;
}
__declspec(dllexport) VOID HostDirectoryLink(ULONG slot, ULONG number, ULONG mode,
    ULONG status, BOOLEAN cached, BOOLEAN staleDirectory) {
    if (slot >= 8 || number >= 8192) return;
    LinkNumbers[slot] = number; LinkStatuses[slot] = status;
    LinkCached[slot] = cached; LinkEntries[slot].Inode = Inodes[number];
    LinkEntries[slot].Inode.i_ino = number; LinkEntries[slot].Refercount = 1;
    LinkEntries[slot].FileAttr = FILE_ATTRIBUTE_REPARSE_POINT |
        (staleDirectory ? FILE_ATTRIBUTE_DIRECTORY : 0);
    LinkTargets[slot].Inode.i_mode = mode; LinkTargets[slot].Refercount = 1;
}
__declspec(dllexport) VOID HostDirectoryOpeningIdentity(ULONG role, ULONG uid, ULONG gid) {
    Ccb.OpenRole = role; Ccb.OpenIds.Uid = uid; Ccb.OpenIds.Gid = gid;
    /* A deferred query context has no valid create subject. Its stale values
     * must never replace the directory handle's opening identity. */
    Context.ReaderIds.Uid = 0; Context.ReaderIds.Gid = 0;
    ClearFlag(Context.Flags, IRP_CONTEXT_FLAG_PUBLIC_READER);
}
__declspec(dllexport) VOID HostDirectoryLinkIdentity(ULONG slot, ULONG uid, ULONG gid) {
    if (slot < 8) { LinkTargets[slot].Inode.i_uid = uid; LinkTargets[slot].Inode.i_gid = gid; }
}
__declspec(dllexport) ULONG HostDirectoryLinkMetric(ULONG index) {
    switch (index) {
    case 0: return LinkCalls;
    case 1: return LinkLastUid;
    case 2: return LinkLastGid;
    case 3: return LinkLastRole;
    case 4: return LinkEntries[0].FileAttr;
    case 5: return LinkEntries[0].Refercount;
    case 6: return LinkTargets[0].Refercount;
    default: return 0;
    }
}
__declspec(dllexport) VOID HostDirectoryChecksums(ULONG seed) {
    Super.s_feature_ro_compat |= EXT4_FEATURE_RO_COMPAT_METADATA_CSUM;
    Vcb.sbi.s_csum_seed = seed;
}
__declspec(dllexport) VOID HostDirectoryIndex(BOOLEAN feature, BOOLEAN indexed, int result) {
    if (feature) Super.s_feature_compat |= EXT4_FEATURE_COMPAT_DIR_INDEX;
    else Super.s_feature_compat &= ~EXT4_FEATURE_COMPAT_DIR_INDEX;
    if (indexed) Mcb.Inode.i_flags |= EXT4_INDEX_FL;
    else Mcb.Inode.i_flags &= ~EXT4_INDEX_FL;
    DxResult = result;
}
__declspec(dllexport) VOID HostDirectoryReadFault(ULONG shortRead, ULONG failRead) { ShortRead = shortRead; FailRead = failRead; }
__declspec(dllexport) VOID HostDirectoryFailInode(ULONG number) { FailedInode = number; }
__declspec(dllexport) NTSTATUS HostDirectoryQuery(PVOID buffer, ULONG bytes, UCHAR flags,
                                                 ULONG informationClass, ULONG index, PWCHAR pattern) {
    UNICODE_STRING search;
    RtlZeroMemory(&Stack, sizeof(Stack)); Irp.UserBuffer = buffer; Irp.IoStatus.Information = 0;
    Stack.Flags = flags; Stack.Parameters.QueryDirectory.Length = bytes;
    Stack.Parameters.QueryDirectory.FileInformationClass = informationClass;
    Stack.Parameters.QueryDirectory.FileIndex = index;
    if (pattern) { RtlInitUnicodeString(&search, pattern); Stack.Parameters.QueryDirectory.FileName = &search; }
    return Ext2QueryDirectory(&Context);
}
__declspec(dllexport) ULONGLONG HostDirectoryPosition(VOID) { return Ccb.filp.f_pos; }
__declspec(dllexport) ULONGLONG HostDirectoryInformation(VOID) { return Irp.IoStatus.Information; }
__declspec(dllexport) ULONG HostDirectoryFetches(VOID) { return Fetches; }
__declspec(dllexport) ULONG HostDirectoryFetchBytes(VOID) { return FetchBytes; }
__declspec(dllexport) ULONG HostDirectoryInodeLoads(VOID) { return InodeLoads; }
__declspec(dllexport) ULONG HostDirectoryLookups(VOID) { return Lookups; }
__declspec(dllexport) ULONG HostDirectoryAllocations(VOID) { return Allocations; }
__declspec(dllexport) ULONG HostDirectoryDecodes(VOID) { return Decodes; }
__declspec(dllexport) ULONG HostDirectoryDxCalls(VOID) { return DxCalls; }
__declspec(dllexport) ULONG HostDirectoryDxReleases(VOID) { return DxReleases; }
__declspec(dllexport) ULONG HostDirectoryDxRefills(VOID) { return DxRefills; }
__declspec(dllexport) VOID HostDirectoryDxChange(VOID) { DxName = "changed"; }
__declspec(dllexport) ULONG HostDirectoryInodeFlags(VOID) { return Mcb.Inode.i_flags; }
__declspec(dllexport) VOID HostDirectoryFillBegin(PVOID buffer, ULONG bytes, ULONG informationClass, BOOLEAN single) {
    RtlZeroMemory(&Fill, sizeof(Fill)); RtlZeroMemory(buffer, bytes);
    Fill.efc_irp = &Context; Fill.efc_buf = buffer; Fill.efc_size = bytes;
    Fill.efc_fi = informationClass; Fill.efc_single = single; Fill.efc_match_all = TRUE;
}
__declspec(dllexport) int HostDirectoryFill(PCSTR name, int length, ULONG offset, ULONG number) {
    return Ext2FillEntry(&Fill, name, length, offset, number, 1);
}
__declspec(dllexport) NTSTATUS HostDirectoryFillStatus(VOID) { return Fill.efc_status; }
__declspec(dllexport) ULONG HostDirectoryFillFinish(VOID) {
    if (Fill.efc_start >= sizeof(ULONG)) *(PULONG)(Fill.efc_buf + Fill.efc_prev) = 0;
    return Fill.efc_start;
}
