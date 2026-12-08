/* SPDX-License-Identifier: GPL-2.0-only
 * Windows host adapter for the kernel-only registry, resource and Cache Manager
 * calls. The map implementation and range-coherency function are compiled
 * as written in the driver. This DLL never opens a device or a registry key.
 */
#include "ext2fs.h"
#include "ext4namespace_tx.h"
#include "ext4open.h"

NTSTATUS TestUtf8Roundtrip(const WCHAR *Input, ULONG InputBytes,
    UCHAR *Encoded, ULONG *EncodedBytes, WCHAR *Decoded, ULONG *DecodedBytes)
{
    ULONG expected = 0, actual = 0, restored = 0;
    NTSTATUS status;
    if (!EncodedBytes || !DecodedBytes) return STATUS_INVALID_PARAMETER;
    status = Ext4EncodeUtf8(Input, InputBytes, NULL, 0, &expected);
    if (!NT_SUCCESS(status)) return status;
    status = Ext4EncodeUtf8(Input, InputBytes, Encoded, *EncodedBytes, &actual);
    if (!NT_SUCCESS(status)) return status;
    if (expected != actual) return STATUS_DATA_ERROR;
    status = Ext4DecodeUtf8(Encoded, actual, NULL, 0, &expected);
    if (!NT_SUCCESS(status)) return status;
    status = Ext4DecodeUtf8(Encoded, actual, Decoded, *DecodedBytes, &restored);
    if (!NT_SUCCESS(status)) return status;
    if (expected != restored) return STATUS_DATA_ERROR;
    *EncodedBytes = actual; *DecodedBytes = restored;
    return STATUS_SUCCESS;
}
#include "ext4open.h"

__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);
__declspec(dllimport) VOID WINAPI AcquireSRWLockExclusive(PVOID);
__declspec(dllimport) VOID WINAPI ReleaseSRWLockExclusive(PVOID);

static UCHAR stored[sizeof(EXT4_USER_MAP) * EXT4CTL_MAX_USERS];
static ULONG storedLength;
static BOOLEAN present, failSave;
static EXT4_USER_MAP legacyMap;
static BOOLEAN legacyPresent;
static ULONG_PTR hostLock;
static NTSTATUS cacheStatus;
static KIRQL hostIrql;
static ULONG cacheCalls, cacheFlags, cacheLength;
static LONGLONG cacheOffset;

static NTSTATUS LoadValue(HANDLE key, PKEY_VALUE_PARTIAL_INFORMATION value, ULONG capacity, PULONG size)
{
    BOOLEAN legacy = key == (HANDLE)2;
    ULONG length = legacy ? sizeof(legacyMap) : storedLength;
    if (!(legacy ? legacyPresent : present)) return STATUS_OBJECT_NAME_NOT_FOUND;
    *size = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + length;
    if (capacity < *size) return STATUS_BUFFER_TOO_SMALL;
    value->Type = REG_BINARY;
    value->DataLength = length;
    memcpy(value->Data, legacy ? (PVOID)&legacyMap : (PVOID)stored, length);
    return STATUS_SUCCESS;
}

static NTSTATUS SaveValue(const VOID *data, ULONG bytes)
{
    if (failSave) { failSave = FALSE; return STATUS_IO_DEVICE_ERROR; }
    if (bytes > sizeof(stored)) return STATUS_BUFFER_TOO_SMALL;
    if (bytes) memcpy(stored, data, bytes);
    present = TRUE;
    storedLength = bytes;
    return STATUS_SUCCESS;
}

#define ExInitializeResourceLite(lock) STATUS_SUCCESS
#define ExDeleteResourceLite(lock) ((void)0)
#define ExAcquireResourceSharedLite(lock, wait) AcquireSRWLockExclusive(&hostLock)
#define ExAcquireResourceExclusiveLite(lock, wait) AcquireSRWLockExclusive(&hostLock)
#define ExReleaseResourceLite(lock) ReleaseSRWLockExclusive(&hostLock)
#define ExAllocatePool2(flags, bytes, tag) HeapAlloc(GetProcessHeap(), 8, bytes)
#define ExFreePoolWithTag(ptr, tag) ((void)HeapFree(GetProcessHeap(), 0, ptr))
static NTSTATUS OpenMapKey(DRIVER_REGKEY_TYPE which, ACCESS_MASK access, PHANDLE key)
{
    if (which == DriverRegKeyParameters) {
        if (access & KEY_SET_VALUE) return STATUS_ACCESS_DENIED;
        if (!legacyPresent) return STATUS_OBJECT_NAME_NOT_FOUND;
        *key = (HANDLE)2;
        return STATUS_SUCCESS;
    }
    if (which != DriverRegKeyPersistentState) return STATUS_INVALID_PARAMETER;
    *key = (HANDLE)1;
    return STATUS_SUCCESS;
}
#define IoOpenDriverRegistryKey(driver, which, rights, flags, key) OpenMapKey(which, rights, key)
#define ZwClose(key) ((void)0)
#define ZwQueryValueKey(key, name, type, data, bytes, size) LoadValue(key, data, bytes, size)
#define ZwSetValueKey(key, name, title, type, data, bytes) SaveValue(data, bytes)
#include "../Ext4Fsd/usermap.c"

VOID TestResetStore(VOID) { storedLength = 0; present = FALSE; failSave = FALSE; legacyPresent = FALSE; }
VOID TestProvisionLegacy(const EXT4_USER_MAP *row) { legacyMap = *row; legacyPresent = TRUE; }

/* Exercise the same encoder as Ext2SaveInode. The fixture supplies an existing
 * initialized tail block, so growth inside it changes only the inode and data. */
NTSTATUS TestAppendInode(PEXT2_SUPER_BLOCK disk, struct ext4_inode *raw, ULONG slotBytes,
                         ULONG ino, ULONG oldSize, ULONG newSize, ULONG seconds)
{
    struct super_block sb = {0};
    struct ext4_sb_info info = {0};
    struct ext4_inode_info unused = {0};
    struct inode node = {0};
    if (!disk || !raw || !ino || !ext4_superblock_csum_verify(disk) ||
        disk->s_magic != EXT2_SUPER_MAGIC || disk->s_log_block_size > 2 ||
        disk->s_inode_size != slotBytes || slotBytes < sizeof(*raw) ||
        raw->i_extra_isize > slotBytes - EXT4_GOOD_OLD_INODE_SIZE ||
        (raw->i_extra_isize & 3) || !S_ISREG(raw->i_mode) ||
        newSize <= oldSize || newSize > (1024UL << disk->s_log_block_size))
        return STATUS_INVALID_PARAMETER;
    sb.s_fs_info = &info;
    sb.s_blocksize_bits = (UCHAR)(10 + disk->s_log_block_size);
    info.s_es = disk;
    info.s_inode_size = slotBytes;
    info.s_csum_seed = (disk->s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED) ?
                       disk->s_checksum_seed : crc32c(~0u, disk->s_uuid, sizeof(disk->s_uuid));
    node.i_sb = &sb;
    node.i_ino = ino;
    Ext2DecodeInode(&node, raw);
    if (!ext4_inode_csum_verify(&node, raw, &unused) || node.i_size != oldSize)
        return STATUS_DISK_CORRUPT_ERROR;
    node.i_size = newSize;
    node.i_mtime = node.i_ctime = seconds;
    node.i_mtime_extra = node.i_ctime_extra = 0;
    return Ext2EncodeInode(raw, &node) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
VOID TestFailNextSave(VOID) { failSave = TRUE; }
NTSTATUS TestCorruptStore(const UCHAR *data, ULONG size) { return SaveValue(data, size); }
NTSTATUS TestUserControl(ULONG operation, PVOID buffer, ULONG inSize, ULONG outSize, PULONG_PTR bytes)
{
    const ULONG codes[] = { EXT4CTL_SET_USER, EXT4CTL_LIST_USERS, EXT4CTL_REMOVE_USER };
    if (operation >= RTL_NUMBER_OF(codes)) return STATUS_INVALID_PARAMETER;
    return Ext2UserMapControl(codes[operation], buffer, inSize, outSize, bytes);
}

BOOLEAN TestMode(ULONG uid, ULONG gid, ULONG owner, ULONG group, USHORT mode, BOOLEAN acl, ULONG required)
{
    EXT2_IRP_CONTEXT context = {0};
    struct inode node = {0};
    context.ReaderIds.Uid = uid; context.ReaderIds.Gid = gid;
    node.i_uid = owner; node.i_gid = group; node.i_mode = mode; node.i_needs_acl = acl;
    return Ext2ReaderAllowed(&context, &node, required);
}

BOOLEAN TestWritableInode(USHORT mode, USHORT links, ULONG flags, BOOLEAN acl, ULONGLONG xattr)
{
    struct inode node = {0};
    struct super_block sb = {0};
    struct ext4_sb_info info = {0};
    EXT2_SUPER_BLOCK disk = {0};
    disk.s_first_ino = 11; disk.s_inodes_count = 1024;
    info.s_es = &disk; sb.s_fs_info = &info;
    node.i_sb = &sb; node.i_ino = 12;
    node.i_mode = mode; node.i_nlink = links; node.i_flags = flags;
    node.i_needs_acl = acl; node.i_file_acl = xattr;
    return Ext4WritableInodeAllowed(&node);
}

static VOID HostCacheFlush(PSECTION_OBJECT_POINTERS section, PLARGE_INTEGER offset, ULONG length,
                           PIO_STATUS_BLOCK status, ULONG flags)
{
    cacheCalls++;
    cacheFlags = flags;
    cacheOffset = offset->QuadPart;
    cacheLength = length;
    status->Status = cacheStatus;
}
#define KeGetCurrentIrql() hostIrql
#define CcCoherencyFlushAndPurgeCache HostCacheFlush
#include "../Ext4Fsd/coherency.c"

NTSTATUS TestRange(BOOLEAN cached, BOOLEAN write, UCHAR irql, NTSTATUS result,
                   LONGLONG offset, ULONG length, ULONG *observed, LONGLONG *observedOffset)
{
    EXT2_FCB file = {0};
    LARGE_INTEGER start;
    NTSTATUS status;
    cacheCalls = cacheFlags = cacheLength = 0;
    cacheOffset = 0;
    cacheStatus = result;
    hostIrql = irql;
    if (cached) file.SectionObject.DataSectionObject = &file;
    start.QuadPart = offset;
    status = Ext2CoherentRange(&file, &start, length, write);
    observed[0] = cacheCalls;
    observed[1] = cacheFlags;
    observed[2] = cacheLength;
    *observedOffset = cacheOffset;
    return status;
}
