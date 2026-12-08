/* SPDX-License-Identifier: GPL-2.0-only
 * Actual access/usermap/inode-cache/loader code with counted host adapters.
 * Registry and inode I/O are memory models. Real-token mode calls Windows
 * token queries and AccessCheck; no device, registry or driver is opened.
 */
#include "driver_host.c"
#include "ext4identity_cache.h"
#include "ext4inode_cache.h"
#include "linux/ext4_xattr.h"

__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, PHANDLE);
__declspec(dllimport) BOOL WINAPI OpenThreadToken(HANDLE, DWORD, BOOL, PHANDLE);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, DWORD, PDWORD);
__declspec(dllimport) BOOL WINAPI DuplicateTokenEx(HANDLE, DWORD, PVOID, SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE, PHANDLE);
__declspec(dllimport) BOOL WINAPI AccessCheck(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING,
    PPRIVILEGE_SET, PDWORD, PDWORD, PBOOL);
__declspec(dllimport) BOOL WINAPI IsTokenRestricted(HANDLE);
__declspec(dllimport) DWORD WINAPI GetLastError(VOID);
__declspec(dllimport) BOOL WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID WINAPI AcquireSRWLockShared(PVOID);
__declspec(dllimport) VOID WINAPI ReleaseSRWLockShared(PVOID);

typedef struct {
    ULONGLONG AclChecks, StatsQueries, UserQueries, RestrictedChecks, SidLookups;
    ULONGLONG TokenAllocations, InodeAllocations, MetadataReads, CrcChecks, AclScans;
} HOST_COUNTS;
static HOST_COUNTS Counts;
#define COUNT(field) ((void)InterlockedIncrement64((volatile LONG64 *)&Counts.field))
typedef struct {
    HANDLE Real;
    ULONGLONG Id, Modified;
    ULONG Role, Restricted, FailStatistics;
    UCHAR Sid[68];
} HOST_TOKEN;
static HOST_TOKEN Tokens[128];
static HANDLE RealPrimaryHandle;
static GENERIC_MAPPING HostMapping = { FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                      FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };

static PACCESS_TOKEN HostSubjectToken(PSECURITY_SUBJECT_CONTEXT subject)
{
    return subject->ClientToken ? subject->ClientToken : subject->PrimaryToken;
}
static BOOLEAN HostRestricted(PACCESS_TOKEN token)
{
    HOST_TOKEN *host = (HOST_TOKEN *)token;
    InterlockedIncrement64((volatile LONG64 *)&Counts.RestrictedChecks);
    return host && (host->Real ? (BOOLEAN)IsTokenRestricted(host->Real) : !!host->Restricted);
}
static NTSTATUS HostQueryToken(PACCESS_TOKEN token, TOKEN_INFORMATION_CLASS which, PVOID *result)
{
    HOST_TOKEN *host = (HOST_TOKEN *)token;
    ULONG bytes = 0;
    *result = NULL;
    if (!host) return STATUS_INVALID_PARAMETER;
    if (which == TokenStatistics) COUNT(StatsQueries);
    else if (which == TokenUser) COUNT(UserQueries);
    else return STATUS_INVALID_INFO_CLASS;
    if (host->Real) {
        GetTokenInformation(host->Real, which, NULL, 0, &bytes);
        if (!bytes) return STATUS_ACCESS_DENIED;
        *result = HeapAlloc(GetProcessHeap(), 8, bytes);
        if (!*result) return STATUS_INSUFFICIENT_RESOURCES;
        COUNT(TokenAllocations);
        if (!GetTokenInformation(host->Real, which, *result, bytes, &bytes)) {
            HeapFree(GetProcessHeap(), 0, *result); *result = NULL;
            return STATUS_ACCESS_DENIED;
        }
        return STATUS_SUCCESS;
    }
    if (which == TokenStatistics) {
        PTOKEN_STATISTICS statistics;
        if (host->FailStatistics) return STATUS_ACCESS_DENIED;
        statistics = HeapAlloc(GetProcessHeap(), 8, sizeof(*statistics));
        if (!statistics) return STATUS_INSUFFICIENT_RESOURCES;
        statistics->TokenId.LowPart = (ULONG)host->Id;
        statistics->TokenId.HighPart = (LONG)(host->Id >> 32);
        statistics->ModifiedId.LowPart = (ULONG)host->Modified;
        statistics->ModifiedId.HighPart = (LONG)(host->Modified >> 32);
        *result = statistics;
    } else {
        PTOKEN_USER user = HeapAlloc(GetProcessHeap(), 8, sizeof(*user) + sizeof(host->Sid));
        if (!user) return STATUS_INSUFFICIENT_RESOURCES;
        user->User.Sid = (PSID)(user + 1);
        RtlCopyMemory(user->User.Sid, host->Sid, sizeof(host->Sid));
        *result = user;
    }
    COUNT(TokenAllocations);
    return STATUS_SUCCESS;
}
static BOOLEAN HostAccess(PSECURITY_DESCRIPTOR descriptor, PSECURITY_SUBJECT_CONTEXT subject,
    BOOLEAN locked, ACCESS_MASK desired, ACCESS_MASK previous, PPRIVILEGE_SET *unused,
    PGENERIC_MAPPING mapping, KPROCESSOR_MODE mode, PACCESS_MASK granted, PNTSTATUS status)
{
    HOST_TOKEN *host = (HOST_TOKEN *)HostSubjectToken(subject);
    UNREFERENCED_PARAMETER(locked); UNREFERENCED_PARAMETER(previous);
    UNREFERENCED_PARAMETER(unused); UNREFERENCED_PARAMETER(mode);
    COUNT(AclChecks);
    *granted = 0; *status = STATUS_ACCESS_DENIED;
    if (!host) return FALSE;
    if (host->Real) {
        UCHAR privileges[1024];
        DWORD length = sizeof(privileges), value = 0;
        BOOL allowed = FALSE;
        HANDLE effective = host->Real, duplicate = NULL;
        if (!subject->ClientToken) {
            if (!DuplicateTokenEx(host->Real, TOKEN_QUERY, NULL, SecurityIdentification,
                                  TokenImpersonation, &duplicate)) return FALSE;
            effective = duplicate;
        }
        if (!AccessCheck(descriptor, effective, desired, mapping,
                         (PPRIVILEGE_SET)privileges, &length, &value, &allowed)) allowed = FALSE;
        if (duplicate) CloseHandle(duplicate);
        *granted = value;
        *status = allowed ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
        return !!allowed;
    }
    if (subject->ClientToken && subject->ImpersonationLevel == SecurityAnonymous) return FALSE;
    *granted = host->Role;
    *status = host->Role ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    return !!host->Role;
}
static VOID HostLookup(PSID sid, EXT4_IDS *ids)
{
    COUNT(SidLookups); Ext2LookupIds(sid, ids);
}
static VOID HostResolve(const EXT4_IDENTITY_KEY *key, ULONG role, PSID sid, EXT4_IDS *ids)
{
    if (role == EXT2_ROLE_PUBLIC && sid) COUNT(SidLookups);
    Ext4ResolveIdentity(key, role, sid, ids);
}
#define SeLockSubjectContext(subject) ((void)0)
#define SeUnlockSubjectContext(subject) ((void)0)
#define SeCaptureSubjectContext(subject) do { RtlZeroMemory(subject, sizeof(*(subject))); (subject)->PrimaryToken = (PACCESS_TOKEN)&Tokens[0]; } while (0)
#define SeReleaseSubjectContext(subject) ((void)0)
#undef SeQuerySubjectContextToken
#define SeQuerySubjectContextToken HostSubjectToken
#define SeTokenIsRestricted HostRestricted
#define SeQueryInformationToken HostQueryToken
#define SeAccessCheck HostAccess
#define IoGetFileObjectGenericMapping() (&HostMapping)
#undef ExFreePool
#define ExFreePool(ptr) ((void)HeapFree(GetProcessHeap(), 0, ptr))
#define Ext4ResolveIdentity HostResolve
#define Ext2LookupIds HostLookup
#include "../Ext4Fsd/access.c"
#include "access_role_baseline.inc"
#undef Ext4ResolveIdentity
#undef Ext2LookupIds

VOID TestCacheCounts(HOST_COUNTS *out) { *out = Counts; }
VOID TestResetCacheCounts(VOID) { RtlZeroMemory(&Counts, sizeof(Counts)); }
VOID TestToken(ULONG index, ULONGLONG id, ULONGLONG modified, ULONG role,
    ULONG restricted, ULONG rid, ULONG failStatistics)
{
    HOST_TOKEN *token;
    if (index >= RTL_NUMBER_OF(Tokens)) return;
    token = &Tokens[index]; RtlZeroMemory(token, sizeof(*token));
    token->Id = id; token->Modified = modified; token->Role = role;
    token->Restricted = restricted; token->FailStatistics = failStatistics;
    token->Sid[0] = 1; token->Sid[1] = 2; token->Sid[7] = 5;
    *(ULONG *)(token->Sid + 8) = 21; *(ULONG *)(token->Sid + 12) = rid;
}
ULONG TestSubject(ULONG primary, ULONG client, ULONG level, ULONG baseline, EXT4_IDS *ids)
{
    SECURITY_SUBJECT_CONTEXT subject = {0};
    subject.PrimaryToken = primary < RTL_NUMBER_OF(Tokens) ? (PACCESS_TOKEN)&Tokens[primary] : NULL;
    subject.ClientToken = client < RTL_NUMBER_OF(Tokens) ? (PACCESS_TOKEN)&Tokens[client] : NULL;
    subject.ImpersonationLevel = level;
    return baseline ? BaselineSubjectRole(&subject, ids) : Ext2SubjectRole(&subject, ids);
}
NTSTATUS TestMapToken(ULONG index, ULONG uid, ULONG gid, ULONG remove)
{
    EXT4_USER_MAP map = {0}; ULONG_PTR bytes;
    if (index >= RTL_NUMBER_OF(Tokens)) return STATUS_INVALID_PARAMETER;
    map.Ids.Uid = uid; map.Ids.Gid = gid; map.SidBytes = 16;
    RtlCopyMemory(map.Sid, Tokens[index].Sid, 16);
    return Ext2UserMapControl(remove ? EXT4CTL_REMOVE_USER : EXT4CTL_SET_USER,
                              &map, sizeof(map), 0, &bytes);
}
NTSTATUS TestCacheInitialize(VOID)
{
    static UCHAR system[] = {1,1,0,0,0,0,0,5,18,0,0,0};
    static UCHAR admins[] = {1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0};
    static UCHAR authenticated[] = {1,1,0,0,0,0,0,5,11,0,0,0};
    NTSTATUS status = Ext2InitializeOpenPolicy(system, admins, authenticated);
    if (RealPrimaryHandle) CloseHandle(RealPrimaryHandle);
    RealPrimaryHandle = NULL;
    if (!OpenProcessToken((HANDLE)-1, TOKEN_QUERY | TOKEN_DUPLICATE, &RealPrimaryHandle))
        return STATUS_ACCESS_DENIED;
    TestResetStore();
    if (NT_SUCCESS(status)) status = Ext2InitializeUserMap(NULL);
    return status;
}
ULONG TestRealSubject(ULONG baseline, EXT4_IDS *ids)
{
    HOST_TOKEN primary = {0}, client = {0};
    SECURITY_SUBJECT_CONTEXT subject = {0};
    TOKEN_STATISTICS statistics; DWORD length;
    ULONG role;
    primary.Real = RealPrimaryHandle;
    if (!primary.Real) return MAXULONG;
    subject.PrimaryToken = (PACCESS_TOKEN)&primary;
    if (OpenThreadToken((HANDLE)-2, TOKEN_QUERY, TRUE, &client.Real)) {
        subject.ClientToken = (PACCESS_TOKEN)&client;
        if (!GetTokenInformation(client.Real, TokenStatistics, &statistics, sizeof(statistics), &length)) {
            CloseHandle(client.Real); return MAXULONG;
        }
        subject.ImpersonationLevel = statistics.ImpersonationLevel;
    } else if (GetLastError() != 1008) { return MAXULONG; }
    role = baseline ? BaselineSubjectRole(&subject, ids) : Ext2SubjectRole(&subject, ids);
    if (client.Real) CloseHandle(client.Real);
    return role;
}
ULONGLONG TestRunSubjects(ULONG primary, ULONG client, ULONG level, ULONG baseline, ULONG count)
{
    EXT4_IDS ids; ULONGLONG total = 0; ULONG i;
    for (i = 0; i < count; ++i) total += TestSubject(primary, client, level, baseline, &ids);
    return total;
}
ULONGLONG TestRunRealSubjects(ULONG baseline, ULONG count)
{
    EXT4_IDS ids; ULONGLONG total = 0; ULONG i;
    for (i = 0; i < count; ++i) total += TestRealSubject(baseline, &ids);
    return total;
}

/* Inode cache: use real production decode/CRC/ACL-scan/loader code; replace only
 * metadata address and read boundaries with controlled in-memory inode bytes. */
static EXT2_VCB Volumes[2];
static struct ext4_sb_info Infos[2];
static EXT2_SUPER_BLOCK Supers[2];
static UCHAR RawInodes[2][1024][4096];
static BOOLEAN FailAllocation;
static POOL_FLAGS LastPoolFlags;
/* A strict boundary, unlike the permissive original host heap adapter: Windows
 * requires exactly an eligible pool flag for these production wrapper calls. */
static PVOID HostStrictAllocatePool2(POOL_FLAGS flags, SIZE_T bytes, ULONG tag)
{
    LastPoolFlags = flags;
    if (flags != POOL_FLAG_NON_PAGED && flags != POOL_FLAG_PAGED) return NULL;
    if (FailAllocation) { FailAllocation = FALSE; return NULL; }
    if (tag == EXT2_INODE_MAGIC) COUNT(InodeAllocations);
    return HeapAlloc(GetProcessHeap(), 8, bytes);
}
#undef ExAllocatePool2
#define ExAllocatePool2 HostStrictAllocatePool2
#define Ext2AllocatePool ProductionAllocatePool
#include "pool_allocator.inc"
static PVOID HostInodeAllocate(POOL_TYPE pool, SIZE_T bytes, ULONG tag)
{ return ProductionAllocatePool(pool, bytes, tag); }
BOOLEAN TestPoolAllocation(ULONG pool, PULONGLONG flags)
{
    PVOID result = ProductionAllocatePool((POOL_TYPE)pool, 64, 'tseT');
    *flags = LastPoolFlags;
    if (result) HeapFree(GetProcessHeap(), 0, result);
    return result != NULL;
}
ULONGLONG TestPoolLastFlags(VOID) { return LastPoolFlags; }
#define Ext2FreePool(ptr, tag) ((void)HeapFree(GetProcessHeap(), 0, ptr))
#define Ext2AllocateInode(vcb) HostInodeAllocate(NonPagedPool, (vcb)->InodeSize, EXT2_INODE_MAGIC)
#define Ext2DestroyInode(vcb, inode) ((void)HeapFree(GetProcessHeap(), 0, inode))
#define KeEnterCriticalRegion() ((void)0)
#define KeLeaveCriticalRegion() ((void)0)
#undef ExAcquirePushLockShared
#undef ExReleasePushLockShared
#undef ExAcquirePushLockExclusive
#undef ExReleasePushLockExclusive
#define ExAcquirePushLockShared(lock) AcquireSRWLockShared(lock)
#define ExReleasePushLockShared(lock) ReleaseSRWLockShared(lock)
#define ExAcquirePushLockExclusive(lock) AcquireSRWLockExclusive(lock)
#define ExReleasePushLockExclusive(lock) ReleaseSRWLockExclusive(lock)
#include "../Ext4Fsd/inode_cache.c"
#include "needs_acl.inc"
static BOOLEAN HostNeedsAcl(struct ext4_inode *raw, ULONG bytes, PBOOLEAN hasDefaultAcl)
{ COUNT(AclScans); return Ext2NeedsAcl(raw, bytes, hasDefaultAcl); }
static BOOLEAN HostInodeLba(PEXT2_VCB vcb, ULONG ino, PLONGLONG offset)
{ UNREFERENCED_PARAMETER(vcb); *offset = ino; return ino > 0 && ino < 1024; }
static BOOLEAN HostLoadInodeBuffer(PEXT2_IRP_CONTEXT context, PEXT2_VCB vcb,
    LONGLONG offset, ULONG bytes, PVOID target)
{
    UNREFERENCED_PARAMETER(context);
    if (vcb < Volumes || vcb >= Volumes + 2 || offset <= 0 || offset >= 1024 || bytes > 4096) return FALSE;
    COUNT(MetadataReads);
    RtlCopyMemory(target, RawInodes[vcb - Volumes][offset], bytes); return TRUE;
}
static int HostVerifyInode(struct inode *node, struct ext4_inode *raw, struct ext4_inode_info *unused)
{ COUNT(CrcChecks); return ext4_inode_csum_verify(node, raw, unused); }
#define Ext2GetInodeLba HostInodeLba
#define Ext2LoadBuffer HostLoadInodeBuffer
#define Ext2NeedsAcl HostNeedsAcl
#define ext4_inode_csum_verify HostVerifyInode
#include "inode_loader.inc"
#define Ext2LoadInode BaselineLoadInode
#define Ext4GetCachedInode(vcb, inode) FALSE
#define Ext4InodeCacheReadEpoch(vcb) 0
#define Ext4CacheVerifiedInode(vcb, ino, raw, acl, defaultAcl, epoch) ((void)0)
#include "inode_loader.inc"
#undef Ext2LoadInode
#undef Ext4GetCachedInode
#undef Ext4InodeCacheReadEpoch
#undef Ext4CacheVerifiedInode
#undef ext4_inode_csum_verify

BOOLEAN TestInodeInitialize(ULONG volume, ULONG bytes, ULONG fail)
{
    PEXT2_VCB vcb;
    if (volume >= 2 || bytes < 128 || bytes > 4096) return FALSE;
    vcb = &Volumes[volume]; Ext4DestroyInodeCache(vcb);
    RtlZeroMemory(vcb, sizeof(*vcb)); RtlZeroMemory(&Infos[volume], sizeof(Infos[volume]));
    RtlZeroMemory(&Supers[volume], sizeof(Supers[volume]));
    vcb->Flags = VCB_READ_ONLY_BUILD | VCB_INITIALIZED | VCB_MOUNTED;
    vcb->InodeSize = bytes; vcb->sb.s_fs_info = &Infos[volume];
    vcb->SuperBlock = &Supers[volume]; Supers[volume].s_log_block_size = 2;
    vcb->BlockSize = 4096;
    vcb->sb.s_blocksize_bits = 12;
    Infos[volume].s_es = &Supers[volume]; Infos[volume].s_inode_size = bytes;
    Infos[volume].s_csum_seed = 0x12345678;
    Supers[volume].s_feature_ro_compat = EXT4_FEATURE_RO_COMPAT_METADATA_CSUM | EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE;
    FailAllocation = !!fail;
    return Ext4InitializeInodeCache(vcb);
}
VOID TestInodeRaw(ULONG volume, ULONG ino, ULONG uid, ULONG gid, USHORT mode,
    ULONG acl, ULONG generation, ULONGLONG size, ULONG corrupt)
{
    struct ext4_inode *raw; struct inode node = {0}; struct ext4_inode_info unused = {0};
    if (volume >= 2 || !ino || ino >= 1024) return;
    raw = (struct ext4_inode *)RawInodes[volume][ino]; RtlZeroMemory(raw, 4096);
    raw->i_mode = mode; raw->i_links_count = 1; raw->i_flags = EXT4_EXTENTS_FL;
    raw->i_uid = (USHORT)uid; raw->osd2.linux2.l_i_uid_high = (USHORT)(uid >> 16);
    raw->i_gid = (USHORT)gid; raw->osd2.linux2.l_i_gid_high = (USHORT)(gid >> 16);
    raw->i_generation = generation; raw->i_size_lo = (ULONG)size; raw->i_size_high = (ULONG)(size >> 32);
    if (Volumes[volume].InodeSize >= 160) raw->i_extra_isize = 32;
    if (acl == 1) raw->i_file_acl_lo = 8192;
    if ((acl == 2 || acl == 3) && Volumes[volume].InodeSize >= 180) {
        *(ULONG *)((UCHAR *)raw + 160) = EXT4_XATTR_MAGIC;
        ((struct ext4_xattr_entry *)((UCHAR *)raw + 164))->e_name_index = acl == 2 ?
            EXT4_XATTR_INDEX_POSIX_ACL_ACCESS : EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT;
    }
    node.i_ino = ino; node.i_sb = &Volumes[volume].sb; node.i_generation = generation;
    ext4_inode_csum_set(&node, raw, &unused);
    if (corrupt) raw->i_checksum_lo ^= 1;
}

BOOLEAN TestInodeImport(ULONG volume, ULONG ino, const EXT2_SUPER_BLOCK *super,
    const UCHAR *raw, ULONG bytes)
{
    if (volume >= 2 || !ino || ino >= 1024 || !super || !raw ||
        bytes != Volumes[volume].InodeSize || bytes > 4096 || super->s_log_block_size > 2)
        return FALSE;
    Supers[volume] = *super;
    Infos[volume].s_csum_seed = super->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED ?
        super->s_checksum_seed : crc32c(~0u, super->s_uuid, 16);
    RtlCopyMemory(RawInodes[volume][ino], raw, bytes);
    return TRUE;
}
typedef struct {
    ULONG Uid, Gid, Mode, NeedsAcl, HasDefaultAcl, Generation, PrivatePreserved;
    ULONGLONG Size;
} HOST_INODE;
BOOLEAN TestInodeRead(ULONG volume, ULONG ino, ULONG baseline, HOST_INODE *out)
{
    struct inode node = {0}; BOOLEAN ok;
    if (volume >= 2) return FALSE;
    node.i_sb = &Volumes[volume].sb; node.i_ino = ino; node.i_priv = out;
    ok = baseline ? BaselineLoadInode(&Volumes[volume], &node) : Ext2LoadInode(&Volumes[volume], &node);
    out->Uid = node.i_uid; out->Gid = node.i_gid; out->Mode = node.i_mode;
    out->NeedsAcl = node.i_needs_acl; out->Generation = node.i_generation;
    out->HasDefaultAcl = node.i_has_default_acl;
    out->PrivatePreserved = node.i_priv == out && node.i_sb == &Volumes[volume].sb;
    out->Size = node.i_size;
    return ok;
}
VOID TestInodeAction(ULONG volume, ULONG action)
{
    PEXT2_VCB vcb; if (volume >= 2) return; vcb = &Volumes[volume];
    if (action == 0) Ext4InvalidateInodeCache(vcb);
    else if (action == 1) Ext4BeginInodeCacheWrite(vcb);
    else if (action == 2) Ext4EndInodeCacheWrite(vcb);
    else if (action == 3) Ext4DestroyInodeCache(vcb);
    else if (action == 4) Ext4PoisonInodeCache(vcb);
}
VOID TestInodeFlags(ULONG volume, ULONG blocked)
{
    static const ULONG flags[] = {0, VCB_DEVICE_REMOVED, VCB_DISMOUNT_PENDING, VCB_BEING_CLOSED,
        VCB_BEING_DROPPED, VCB_JOURNAL_RECOVER};
    if (volume < 2 && blocked < RTL_NUMBER_OF(flags))
        Volumes[volume].Flags = VCB_READ_ONLY_BUILD | VCB_INITIALIZED | VCB_MOUNTED | flags[blocked];
}
ULONGLONG TestInodeEpoch(ULONG volume) { return Ext4InodeCacheReadEpoch(&Volumes[volume]); }
VOID TestInodeStore(ULONG volume, ULONG ino, ULONGLONG epoch, ULONG acl)
{ Ext4CacheVerifiedInode(&Volumes[volume], ino, RawInodes[volume][ino], !!acl, FALSE, epoch); }
VOID TestInodeStats(ULONG volume, EXT4_INODE_CACHE_STATS *stats)
{ Ext4QueryInodeCacheStats(volume == MAXULONG ? NULL : &Volumes[volume], stats); }
BOOLEAN TestInodeCached(ULONG volume, ULONG ino)
{
    struct inode node = {0}; node.i_sb = &Volumes[volume].sb; node.i_ino = ino;
    return Ext4GetCachedInode(&Volumes[volume], &node);
}
ULONGLONG TestRunInodes(ULONG volume, ULONG ino, ULONG baseline, ULONG count)
{
    HOST_INODE out; ULONGLONG total = 0; ULONG i;
    for (i = 0; i < count; ++i) total += TestInodeRead(volume, ino, baseline, &out);
    return total;
}

/* Fault the actual lower buffer loader, including the early __leave paths. */
static struct buffer_head BufferHead;
static UCHAR BufferBytes[4096];
static ULONG BufferMode, BufferCalls, BufferReleases;
static struct buffer_head *HostGetBlock(struct super_block *sb, sector_t block)
{
    UNREFERENCED_PARAMETER(sb); UNREFERENCED_PARAMETER(block);
    ++BufferCalls;
    if (!BufferMode || (BufferMode == 3 && BufferCalls > 1)) return NULL;
    BufferHead.b_data = (char *)BufferBytes;
    return &BufferHead;
}
static VOID HostFinishBlock(struct buffer_head **head)
{ if (*head) ++BufferReleases; *head = NULL; }
#undef Ext2LoadBuffer
#define Ext2LoadBuffer ProductionLoadBuffer
#define sb_getblk HostGetBlock
#undef buffer_uptodate
#define buffer_uptodate(bh) (BufferMode != 1)
#define bh_submit_read(bh) (-5)
#define fini_bh HostFinishBlock
#undef DbgBreak
#define DbgBreak() ((void)0)
#include "load_buffer.inc"
BOOLEAN TestLoadBufferFailure(ULONG mode, ULONG *released, ULONG *untouched)
{
    UCHAR output[32]; BOOLEAN result;
    BufferMode = mode; BufferCalls = BufferReleases = 0;
    RtlFillMemory(BufferBytes, sizeof(BufferBytes), 0x5a);
    RtlFillMemory(output, sizeof(output), 0xa5);
    result = ProductionLoadBuffer(NULL, &Volumes[0], mode == 3 ? 4090 : 0, sizeof(output), output);
    *released = BufferReleases;
    *untouched = output[0] == 0xa5 && output[31] == 0xa5;
    return result;
}
