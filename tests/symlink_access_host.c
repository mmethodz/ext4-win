/* Actual pathname/resolver bodies, with generated-inode/block reads in memory. */
#include "ext2fs.h"
#include "ext4open.h"
#include "ext4lookup.h"
#include "linux/ext4_xattr.h"
__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);
#define LIMIT 96

typedef struct
{
    ULONG Ino, Parent, RawBytes, DataBytes, PayloadBytes;
    UCHAR Raw[512], Data[16384], Payload[4096];
} ROW;

static ROW Rows[LIMIT], Original[LIMIT];
static ULONG RowCount, Reads, Loads, BadRefs, Locks, PeakLocks;
static PEXT2_MCB Mcbs[LIMIT * 2];
static ULONG McbCount;
static EXT2_VCB Vcb;
static EXT2_SUPER_BLOCK Super;
static struct nls_table Nls;
static EXT2_GLOBAL Global;
PEXT2_GLOBAL Ext2Global = &Global;

PVOID Ext2AllocatePool(POOL_TYPE Type, SIZE_T Size, ULONG Tag)
{
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(Tag);
    return HeapAlloc(GetProcessHeap(), 8, Size);
}

VOID Ext2FreePool(PVOID P, ULONG Tag)
{
    UNREFERENCED_PARAMETER(Tag);
    if (P) {
        HeapFree(GetProcessHeap(), 0, P);
    }
}

VOID Ext4InvalidateIdentityCache(VOID)
{
}

void unlock_buffer(struct buffer_head *Bh)
{
    UNREFERENCED_PARAMETER(Bh);
}

void __lock_buffer(struct buffer_head *Bh)
{
    UNREFERENCED_PARAMETER(Bh);
}

void __brelse(struct buffer_head *Bh)
{
    Ext2FreePool(Bh, 0);
}

static ROW *Row(ULONG Ino)
{
    ULONG i;
    for (i = 0; i < RowCount; ++i) {
        if (Rows[i].Ino == Ino) {
            return &Rows[i];
        }
    }
    return NULL;
}

static VOID Refer(PEXT2_MCB Mcb)
{
    if (!Mcb) {
        ++BadRefs;
    } else {
        ++Mcb->Refercount;
    }
}

static VOID Derefer(PEXT2_MCB Mcb)
{
    if (!Mcb || !Mcb->Refercount) {
        ++BadRefs;
    } else {
        --Mcb->Refercount;
    }
}

static BOOLEAN Acquire(PERESOURCE Resource, BOOLEAN Wait)
{
    UNREFERENCED_PARAMETER(Resource);
    UNREFERENCED_PARAMETER(Wait);
    if (++Locks > PeakLocks) {
        PeakLocks = Locks;
    }
    return TRUE;
}

static VOID Release(PERESOURCE Resource)
{
    UNREFERENCED_PARAMETER(Resource);
    if (!Locks) {
        ++BadRefs;
    } else {
        --Locks;
    }
}

#undef Ext2ReferMcb
#undef Ext2DerefMcb
#define Ext2ReferMcb Refer
#define Ext2DerefMcb Derefer
#define ExAcquireResourceExclusiveLite Acquire
#define ExReleaseResourceLite Release
#define IoGetRemainingStackSize() 32768
#include "path_functions.inc"

BOOLEAN Ext2IsDot(PUNICODE_STRING Name)
{
    return Name->Length == 2 && Name->Buffer[0] == '.';
}

BOOLEAN Ext2IsDotDot(PUNICODE_STRING Name)
{
    return Name->Length == 4 && Name->Buffer[0] == '.' && Name->Buffer[1] == '.';
}

LARGE_INTEGER Ext2GetInodeTime(ULONG Low, ULONG High)
{
    LARGE_INTEGER value;
    UNREFERENCED_PARAMETER(High);
    value.QuadPart = Low;
    return value;
}

int Ext2CheckFileAccess(PEXT2_VCB Volume, PEXT2_MCB Mcb, int Attempt)
{
    UNREFERENCED_PARAMETER(Volume);
    UNREFERENCED_PARAMETER(Mcb);
    UNREFERENCED_PARAMETER(Attempt);
    return TRUE;
}

BOOLEAN Ext2IsSpecialSystemFile(PUNICODE_STRING Name, BOOLEAN Directory)
{
    UNREFERENCED_PARAMETER(Name);
    UNREFERENCED_PARAMETER(Directory);
    return FALSE;
}

PEXT2_MCB Ext2AllocateMcb(PEXT2_VCB Volume, PUNICODE_STRING Name, PUNICODE_STRING Parent,
                          ULONG Attr)
{
    PEXT2_MCB mcb;
    if (McbCount == RTL_NUMBER_OF(Mcbs)) {
        return NULL;
    }
    mcb = Ext2AllocatePool(NonPagedPool, sizeof(*mcb), 0);
    if (!mcb) {
        return NULL;
    }
    mcb->Inode.i_sb = &Volume->sb;
    mcb->Inode.i_priv = mcb;
    mcb->FileAttr = Attr;
    if (!Ext2BuildName(&mcb->ShortName, Name, NULL) ||
        !Ext2BuildName(&mcb->FullName, Name, Parent)) {
        Ext2FreePool(mcb->ShortName.Buffer, 0);
        Ext2FreePool(mcb->FullName.Buffer, 0);
        Ext2FreePool(mcb, 0);
        return NULL;
    }
    Mcbs[McbCount++] = mcb;
    return mcb;
}

VOID Ext2FreeEntry(struct dentry *Entry)
{
    if (Entry) {
        Ext2FreePool(Entry->d_name.name, 0);
        Ext2FreePool(Entry, 0);
    }
}

VOID Ext2FreeMcb(PEXT2_VCB Volume, PEXT2_MCB Mcb)
{
    ULONG i;
    UNREFERENCED_PARAMETER(Volume);
    for (i = 0; i < McbCount; ++i) {
        if (Mcbs[i] == Mcb) {
            Mcbs[i] = NULL;
        }
    }
    Ext2FreeEntry(Mcb->de);
    Ext2FreePool(Mcb->ShortName.Buffer, 0);
    Ext2FreePool(Mcb->FullName.Buffer, 0);
    Ext2FreePool(Mcb, 0);
}

VOID Ext2LinkTailMcb(PEXT2_VCB Volume, PEXT2_MCB Mcb)
{
    UNREFERENCED_PARAMETER(Volume);
    UNREFERENCED_PARAMETER(Mcb);
}

BOOLEAN Ext2LoadInode(PEXT2_VCB Volume, struct inode *Node)
{
    ROW *r = Row((ULONG)Node->i_ino);
    struct ext4_inode_info unused = {0};
    if (!r) {
        return FALSE;
    }
    ++Loads;
    Ext2DecodeInode(Node, (struct ext4_inode *)r->Raw);
    Node->i_needs_acl =
        Ext2NeedsAcl((struct ext4_inode *)r->Raw, r->RawBytes, &Node->i_has_default_acl);
    return ext4_inode_csum_verify(Node, (struct ext4_inode *)r->Raw, &unused);
}

NTSTATUS Ext2OEMToUnicode(PEXT2_VCB Volume, PUNICODE_STRING Target, POEM_STRING Source)
{
    ULONG bytes = 0;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Volume);
    status = Ext4DecodeUtf8((const UCHAR *)Source->Buffer, Source->Length, Target->Buffer,
                            Target->MaximumLength, &bytes);
    if (NT_SUCCESS(status)) {
        Target->Length = (USHORT)bytes;
    }
    return status;
}

NTSTATUS Ext4LookupIndexedExact(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Volume, PEXT2_MCB Parent,
                                const UCHAR *Name, ULONG Bytes, PULONG Ino)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Volume);
    UNREFERENCED_PARAMETER(Parent);
    UNREFERENCED_PARAMETER(Name);
    UNREFERENCED_PARAMETER(Bytes);
    UNREFERENCED_PARAMETER(Ino);
    return STATUS_NOT_FOUND;
}

struct buffer_head *ext3_bread(struct ext2_icb *Context, struct inode *Node, unsigned long Block,
                               int *Error)
{
    ROW *r = Row((ULONG)Node->i_ino);
    struct buffer_head *bh;
    UNREFERENCED_PARAMETER(Context);
    ++Reads;
    if (!r || (ULONGLONG)(Block + 1) * Vcb.BlockSize > r->DataBytes) {
        *Error = -EIO;
        return NULL;
    }
    bh = Ext2AllocatePool(NonPagedPool, sizeof(*bh), 0);
    if (!bh) {
        *Error = -ENOMEM;
        return NULL;
    }
    bh->b_data = (PCHAR)(r->Data + Block * Vcb.BlockSize);
    bh->b_size = Vcb.BlockSize;
    return bh;
}

NTSTATUS Ext2ScanDir(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Volume, PEXT2_MCB Parent,
                     PUNICODE_STRING Name, PULONG Ino, struct dentry **Entry)
{
    struct dentry *de = Ext2AllocatePool(NonPagedPool, sizeof(*de), 0);
    ULONG bytes = 0;
    NTSTATUS status;
    if (!de) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    de->d_name.name = Ext2AllocatePool(NonPagedPool, 1024, 0);
    if (!de->d_name.name) {
        Ext2FreePool(de, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = Ext4EncodeUtf8(Name->Buffer, Name->Length, (UCHAR *)de->d_name.name, 1024, &bytes);
    de->d_name.len = bytes;
    if (NT_SUCCESS(status)) {
        status = Ext4ScanUtf8Directory(Context, Volume, Parent, de, Ino);
    }
    if (!NT_SUCCESS(status)) {
        Ext2FreeEntry(de);
        return status;
    }
    *Entry = de;
    return status;
}

NTSTATUS Ext2ReadSymlink(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Volume, PEXT2_MCB Mcb, PVOID Buffer,
                         ULONG Size, PULONG Read)
{
    ROW *r = Row((ULONG)Mcb->Inode.i_ino);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Volume);
    ++Reads;
    if (!r || Size > r->PayloadBytes) {
        return STATUS_END_OF_FILE;
    }
    RtlCopyMemory(Buffer, r->Payload, Size);
    *Read = Size;
    return STATUS_SUCCESS;
}

VOID TestPathReset(VOID)
{
    ULONG i;
    UNICODE_STRING root = RTL_CONSTANT_STRING(L"\\");
    for (i = 0; i < McbCount; ++i) {
        if (Mcbs[i]) {
            Ext2FreeMcb(&Vcb, Mcbs[i]);
        }
    }
    RtlZeroMemory(Mcbs, sizeof(Mcbs));
    McbCount = 0;
    BadRefs = Locks = PeakLocks = Reads = Loads = 0;
    Vcb.McbTree = Ext2AllocateMcb(&Vcb, &root, NULL, FILE_ATTRIBUTE_DIRECTORY);
    Vcb.McbTree->Inode.i_ino = 2;
    Vcb.McbTree->Refercount = 1;
    Vcb.McbTree->de = Ext2AllocatePool(NonPagedPool, sizeof(struct dentry), 0);
    Ext2LoadInode(&Vcb, &Vcb.McbTree->Inode);
}

VOID TestPathInitialize(PEXT2_SUPER_BLOCK Sb)
{
    ULONG i;
    for (i = 0; i < McbCount; ++i) {
        if (Mcbs[i]) {
            Ext2FreeMcb(&Vcb, Mcbs[i]);
        }
    }
    McbCount = 0;
    RtlZeroMemory(&Vcb, sizeof(Vcb));
    RtlZeroMemory(Rows, sizeof(Rows));
    RowCount = 0;
    Super = *Sb;
    Vcb.SuperBlock = &Super;
    Vcb.BlockSize = 1024u << Sb->s_log_block_size;
    Vcb.InodeSize = Sb->s_inode_size;
    Vcb.sb.s_priv = &Vcb;
    Vcb.sb.s_fs_info = &Vcb.sbi;
    Vcb.sb.s_blocksize = Vcb.BlockSize;
    Vcb.sb.s_blocksize_bits = 10 + Sb->s_log_block_size;
    Vcb.sbi.s_es = &Super;
    Vcb.sbi.s_inode_size = Vcb.InodeSize;
    Vcb.sbi.s_csum_seed = Sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED
                              ? Sb->s_checksum_seed
                              : crc32c(~0u, Sb->s_uuid, 16);
    Nls.charset = "utf8";
    Vcb.Codepage.PageTable = &Nls;
}

BOOLEAN TestPathNode(ULONG Ino, ULONG Parent, const UCHAR *Raw, ULONG RawBytes, const UCHAR *Data,
                     ULONG DataBytes, const UCHAR *Payload, ULONG PayloadBytes)
{
    ROW *r;
    if (RowCount == LIMIT || RawBytes > 512 || DataBytes > 16384 || PayloadBytes > 4096) {
        return FALSE;
    }
    r = &Rows[RowCount++];
    r->Ino = Ino;
    r->Parent = Parent;
    r->RawBytes = RawBytes;
    r->DataBytes = DataBytes;
    r->PayloadBytes = PayloadBytes;
    RtlCopyMemory(r->Raw, Raw, RawBytes);
    if (DataBytes) {
        RtlCopyMemory(r->Data, Data, DataBytes);
    }
    if (PayloadBytes) {
        RtlCopyMemory(r->Payload, Payload, PayloadBytes);
    }
    return TRUE;
}

VOID TestPathSeal(VOID)
{
    RtlCopyMemory(Original, Rows, sizeof(Rows));
    TestPathReset();
}

ULONG TestPathIntegrity(VOID)
{
    ULONG i, result = (BadRefs || Locks) ? 1 : 0;
    if (RtlCompareMemory(Original, Rows, sizeof(Rows)) != sizeof(Rows)) {
        result |= 2;
    }
    for (i = 0; i < McbCount; ++i) {
        if (Mcbs[i] && S_ISLNK(Mcbs[i]->Inode.i_mode) && Mcbs[i]->Target) {
            result |= 4;
        }
    }
    return result;
}

NTSTATUS TestPathLookup(const WCHAR *Path, ULONG Bytes, ULONG ParentIno, ULONG Uid, ULONG Gid,
                        BOOLEAN Public, ULONG Options, ULONG Required, PULONG Output)
{
    EXT2_IRP_CONTEXT context = {0};
    UNICODE_STRING path;
    PEXT2_MCB target = NULL, parent = NULL;
    ULONG i;
    NTSTATUS status;
    context.ReaderIds.Uid = Uid;
    context.ReaderIds.Gid = Gid;
    if (Public) {
        context.Flags = IRP_CONTEXT_FLAG_PUBLIC_READER;
    }
    RtlZeroMemory(Output, 6 * sizeof(ULONG));
    Reads = Loads = 0;
    if (Bytes > 65532) {
        return STATUS_NAME_TOO_LONG;
    }
    path.Buffer = (PWSTR)Path;
    path.Length = path.MaximumLength = (USHORT)Bytes;
    if (ParentIno) {
        for (i = 0; i < McbCount; ++i) {
            if (Mcbs[i] && Mcbs[i]->Inode.i_ino == ParentIno) {
                parent = Mcbs[i];
                break;
            }
        }
    }
    if (ParentIno && !parent) {
        return STATUS_INVALID_PARAMETER;
    }
    status = Ext2LookupFile(&context, &Vcb, &path, parent, &target, Options);
    if (NT_SUCCESS(status) && Public && Required &&
        !Ext2ReaderAllowed(&context, &target->Inode, Required)) {
        status = STATUS_ACCESS_DENIED;
    }
    if (target) {
        Output[0] = (ULONG)target->Inode.i_ino;
        Output[1] = target->Inode.i_mode;
        Derefer(target);
    }
    Output[2] = Reads;
    Output[3] = Loads;
    for (i = 0; i < McbCount; ++i) {
        if (Mcbs[i]) {
            Output[4] += Mcbs[i]->Refercount;
        }
    }
    Output[5] = PeakLocks;
    return status;
}

ULONG TestPathNameBound(ULONG ParentBytes, ULONG FileBytes)
{
    UNICODE_STRING parent = {0}, file = {0}, target = RTL_CONSTANT_STRING(L"old");
    PWCHAR old;
    BOOLEAN result;
    ULONG flags;
    parent.Buffer = Ext2AllocatePool(PagedPool, ParentBytes + 2, 0);
    parent.Length = (USHORT)ParentBytes;
    file.Buffer = Ext2AllocatePool(PagedPool, FileBytes + 2, 0);
    file.Length = (USHORT)FileBytes;
    target.Buffer = Ext2AllocatePool(PagedPool, 8, 0);
    RtlCopyMemory(target.Buffer, L"old", 8);
    target.MaximumLength = 8;
    for (flags = 0; flags < ParentBytes / 2; ++flags) {
        parent.Buffer[flags] = 'p';
    }
    for (flags = 0; flags < FileBytes / 2; ++flags) {
        file.Buffer[flags] = 'f';
    }
    old = target.Buffer;
    result = Ext2BuildName(&target, &file, &parent);
    flags = result ? 1 : 0;
    if (!result && target.Buffer == old && target.Length == 6 && target.Buffer[0] == 'o') {
        flags |= 2;
    }
    if (result && target.Length == ParentBytes + FileBytes + 2 &&
        target.Buffer[target.Length / 2] == 0) {
        flags |= 4;
    }
    Ext2FreePool(target.Buffer, 0);
    Ext2FreePool(parent.Buffer, 0);
    Ext2FreePool(file.Buffer, 0);
    return flags;
}

NTSTATUS TestPathLongParent(VOID)
{
    UNICODE_STRING large = {0}, path = RTL_CONSTANT_STRING(L"public");
    EXT2_IRP_CONTEXT context = {0};
    PEXT2_MCB result = NULL;
    ULONG i;
    NTSTATUS status;
    TestPathReset();
    large.Buffer = Ext2AllocatePool(PagedPool, 65532, 0);
    large.Length = 65530;
    for (i = 0; i < large.Length / 2; ++i) {
        large.Buffer[i] = 'p';
    }
    if (!Ext2BuildName(&Vcb.McbTree->FullName, &large, NULL)) {
        Ext2FreePool(large.Buffer, 0);
        return STATUS_INTERNAL_ERROR;
    }
    Ext2FreePool(large.Buffer, 0);
    status = Ext2LookupFile(&context, &Vcb, &path, NULL, &result, 0);
    if (result) {
        Derefer(result);
    }
    return status;
}
