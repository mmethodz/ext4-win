/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4identity_cache.h"

static ERESOURCE MapLock;
static HANDLE MapKey;
static UNICODE_STRING MapValue = RTL_CONSTANT_STRING(L"UserMappingsV1");
static EXT4_USER_MAP *Maps;
static ULONG MapCount;
#define MAP_TAG 'mU4E'

typedef struct {
    EXT4_IDENTITY_KEY Key;
    EXT4_IDS Ids;
    ULONGLONG Generation;
    ULONG Role;
    BOOLEAN Valid;
} EXT4_IDENTITY_ENTRY;

/* MapLock also protects this fixed-size cache. Hits need only a shared lock;
 * misses and map publication use the exclusive lock. No pool allocation or
 * token reference is owned by an entry. */
static EXT4_IDENTITY_ENTRY IdentityCache[EXT4_IDENTITY_CACHE_SLOTS];
C_ASSERT(sizeof(IdentityCache) <= 4096);
static ULONGLONG IdentityGeneration;
static BOOLEAN IdentityReady;

static VOID InvalidateIdentityLocked(VOID)
{
    ++IdentityGeneration;
    RtlZeroMemory(IdentityCache, sizeof(IdentityCache));
}

static ULONG IdentityIndex(const EXT4_IDENTITY_KEY *Key)
{
    const ULONG words[] = {Key->TokenId.LowPart, (ULONG)Key->TokenId.HighPart,
        Key->ModifiedId.LowPart, (ULONG)Key->ModifiedId.HighPart,
        Key->PrimaryTokenId.LowPart, (ULONG)Key->PrimaryTokenId.HighPart,
        Key->PrimaryModifiedId.LowPart, (ULONG)Key->PrimaryModifiedId.HighPart,
        Key->ImpersonationLevel, Key->ClientTokenPresent};
    ULONG hash = 2166136261u, i;
    C_ASSERT((EXT4_IDENTITY_CACHE_SLOTS & (EXT4_IDENTITY_CACHE_SLOTS - 1)) == 0);
    C_ASSERT(sizeof(EXT4_IDENTITY_KEY) == 40);
    /* Token and modification LUIDs are often adjacent. Mixing each word avoids
     * the repeated collisions a simple TokenId XOR ModifiedId would create. */
    for (i = 0; i < RTL_NUMBER_OF(words); ++i) hash = (hash ^ words[i]) * 16777619u;
    hash ^= hash >> 16;
    return hash & (EXT4_IDENTITY_CACHE_SLOTS - 1);
}

VOID Ext4InvalidateIdentityCache(VOID)
{
    if (!IdentityReady) return; /* Driver initialization/unload is quiescent. */
    ExAcquireResourceExclusiveLite(&MapLock, TRUE);
    InvalidateIdentityLocked();
    ExReleaseResourceLite(&MapLock);
}

ULONGLONG Ext4IdentityGeneration(VOID)
{
    ULONGLONG generation;
    if (!IdentityReady) return 0;
    ExAcquireResourceSharedLite(&MapLock, TRUE);
    generation = IdentityGeneration;
    ExReleaseResourceLite(&MapLock);
    return generation;
}

BOOLEAN Ext4LookupIdentityCache(const EXT4_IDENTITY_KEY *Key, ULONG *Role, EXT4_IDS *Ids)
{
    const EXT4_IDENTITY_ENTRY *entry;
    BOOLEAN found = FALSE;
    if (!IdentityReady || !Key || !Role || !Ids) return FALSE;
    ExAcquireResourceSharedLite(&MapLock, TRUE);
    entry = &IdentityCache[IdentityIndex(Key)];
    if (entry->Valid && entry->Generation == IdentityGeneration &&
        RtlCompareMemory(&entry->Key, Key, sizeof(*Key)) == sizeof(*Key)) {
        *Ids = entry->Ids;
        *Role = entry->Role;
        found = TRUE;
    }
    ExReleaseResourceLite(&MapLock);
    return found;
}

static BOOLEAN ValidSidRecord(const EXT4_USER_MAP *map)
{
    return map->SidBytes >= 8 && map->SidBytes <= sizeof(map->Sid) &&
           map->SidBytes == 8u + 4u * map->Sid[1] && RtlValidSid((PSID)map->Sid);
}

static BOOLEAN ValidIds(EXT4_IDS ids)
{
    return ids.Uid != 0 && ids.Uid != EXT4CTL_NO_ID && ids.Gid != EXT4CTL_NO_ID;
}

/* Compare only the SID. A sorted array allows parallel read-only binary searches. */
static int CompareSid(const EXT4_USER_MAP *entry, PSID sid, ULONG length)
{
    if (entry->SidBytes != length) return entry->SidBytes < length ? -1 : 1;
    return memcmp(entry->Sid, sid, length);
}

static ULONG FindSid(PSID sid, ULONG length, BOOLEAN *found)
{
    ULONG lo = 0, hi = MapCount;
    while (lo < hi) {
        ULONG mid = lo + (hi - lo) / 2;
        if (CompareSid(&Maps[mid], sid, length) < 0) lo = mid + 1;
        else hi = mid;
    }
    *found = lo < MapCount && CompareSid(&Maps[lo], sid, length) == 0;
    return lo;
}

VOID Ext4ResolveIdentity(const EXT4_IDENTITY_KEY *Key, ULONG Role, PSID Sid, EXT4_IDS *Ids)
{
    BOOLEAN found;
    ULONG index;
    EXT4_IDENTITY_ENTRY *entry;
    Ids->Uid = Ids->Gid = EXT4CTL_NO_ID;
    if (!IdentityReady || (!Key && Role == EXT2_ROLE_ROOT)) return;
    /* Resolve and publish under one lock: remapping cannot leave a freshly
     * populated cache entry containing the preceding mapping's UID/GID. */
    ExAcquireResourceExclusiveLite(&MapLock, TRUE);
    if (Role == EXT2_ROLE_PUBLIC && Sid) {
        index = FindSid(Sid, RtlLengthSid(Sid), &found);
        if (found) *Ids = Maps[index].Ids;
    }
    if (Key && (Role == EXT2_ROLE_ROOT || (Role == EXT2_ROLE_PUBLIC && Sid))) {
        entry = &IdentityCache[IdentityIndex(Key)];
        entry->Key = *Key;
        entry->Ids = *Ids;
        entry->Role = Role;
        entry->Generation = IdentityGeneration;
        entry->Valid = TRUE;
    }
    ExReleaseResourceLite(&MapLock);
}

NTSTATUS Ext2InitializeUserMap(PDRIVER_OBJECT driver)
{
    NTSTATUS status;
    ULONG size = 0, i;
    PKEY_VALUE_PARTIAL_INFORMATION value;
    HANDLE source, legacy = NULL;
    const ULONG header = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data);
    C_ASSERT(sizeof(EXT4_USER_MAP) == 80);

    status = ExInitializeResourceLite(&MapLock);
    if (!NT_SUCCESS(status)) return status;
    InvalidateIdentityLocked();
    IdentityReady = TRUE;
    status = IoOpenDriverRegistryKey(driver, DriverRegKeyPersistentState, KEY_QUERY_VALUE | KEY_SET_VALUE,
                                     0, &MapKey);
    if (!NT_SUCCESS(status)) goto error;
    source = MapKey;
    status = ZwQueryValueKey(source, &MapValue, KeyValuePartialInformation, NULL, 0, &size);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        /* An early install may have provisioned this value in Parameters.
         * That key is immutable on current Windows. Import it only once. */
        status = IoOpenDriverRegistryKey(driver, DriverRegKeyParameters, KEY_QUERY_VALUE, 0, &legacy);
        if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND)
            return STATUS_SUCCESS;
        if (!NT_SUCCESS(status)) goto error;
        source = legacy;
        status = ZwQueryValueKey(source, &MapValue, KeyValuePartialInformation, NULL, 0, &size);
        if (status == STATUS_OBJECT_NAME_NOT_FOUND) { ZwClose(legacy); return STATUS_SUCCESS; }
    }
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) goto error;
    if (size < header || size - header > EXT4CTL_MAX_USERS * sizeof(*Maps)) {
        status = STATUS_REGISTRY_CORRUPT;
        goto error;
    }
    value = ExAllocatePool2(POOL_FLAG_PAGED, size, MAP_TAG);
    if (!value) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto error;
    }
    status = ZwQueryValueKey(source, &MapValue, KeyValuePartialInformation, value, size, &size);
    if (NT_SUCCESS(status)) {
        if (value->Type != REG_BINARY || value->DataLength % sizeof(*Maps) ||
            value->DataLength > size - header)
            status = STATUS_REGISTRY_CORRUPT;
        else if (value->DataLength) {
            Maps = ExAllocatePool2(POOL_FLAG_PAGED, value->DataLength, MAP_TAG);
            if (!Maps) status = STATUS_INSUFFICIENT_RESOURCES;
            else {
                RtlCopyMemory(Maps, value->Data, value->DataLength);
                MapCount = value->DataLength / sizeof(*Maps);
                for (i = 0; i < MapCount; ++i) {
                    if (!ValidSidRecord(&Maps[i]) || !ValidIds(Maps[i].Ids) ||
                        (i && CompareSid(&Maps[i-1], Maps[i].Sid, Maps[i].SidBytes) >= 0)) {
                        status = STATUS_REGISTRY_CORRUPT;
                        break;
                    }
                }
            }
        }
    }
    if (legacy && NT_SUCCESS(status))
        status = ZwSetValueKey(MapKey, &MapValue, 0, REG_BINARY, Maps, MapCount * sizeof(*Maps));
    ExFreePoolWithTag(value, MAP_TAG);
    if (legacy) { ZwClose(legacy); legacy = NULL; }
    if (NT_SUCCESS(status)) return status;
error:
    if (legacy) ZwClose(legacy);
    Ext2DestroyUserMap();
    return status;
}

VOID Ext2DestroyUserMap(VOID)
{
    /* Driver teardown has already drained users of MapLock. */
    IdentityReady = FALSE;
    InvalidateIdentityLocked();
    if (MapKey) ZwClose(MapKey);
    if (Maps) ExFreePoolWithTag(Maps, MAP_TAG);
    MapKey = NULL;
    Maps = NULL;
    MapCount = 0;
    ExDeleteResourceLite(&MapLock);
}

VOID Ext2LookupIds(PSID sid, EXT4_IDS *ids)
{
    BOOLEAN found;
    ULONG index;
    ExAcquireResourceSharedLite(&MapLock, TRUE);
    index = FindSid(sid, RtlLengthSid(sid), &found);
    if (found) *ids = Maps[index].Ids;
    ExReleaseResourceLite(&MapLock);
}

/* Called under the exclusive lock. Persist the replacement before publishing it. */
static NTSTATUS ChangeMap(const EXT4_USER_MAP *input, BOOLEAN remove)
{
    BOOLEAN found;
    ULONG index, count, tail;
    EXT4_USER_MAP *next = NULL;
    NTSTATUS status;
    if (!ValidSidRecord(input) || (!remove && !ValidIds(input->Ids))) return STATUS_INVALID_PARAMETER;
    index = FindSid((PSID)input->Sid, input->SidBytes, &found);
    if (remove && !found) return STATUS_NOT_FOUND;
    if (!remove && found && input->Ids.Uid == Maps[index].Ids.Uid && input->Ids.Gid == Maps[index].Ids.Gid)
        return STATUS_SUCCESS;
    count = MapCount - (found ? 1 : 0) + (remove ? 0 : 1);
    if (count > EXT4CTL_MAX_USERS) return STATUS_QUOTA_EXCEEDED;
    if (count) {
        next = ExAllocatePool2(POOL_FLAG_PAGED, count * sizeof(*next), MAP_TAG);
        if (!next) return STATUS_INSUFFICIENT_RESOURCES;
        if (index) RtlCopyMemory(next, Maps, index * sizeof(*next));
        if (!remove) {
            next[index].Ids = input->Ids;
            next[index].SidBytes = input->SidBytes;
            RtlCopyMemory(next[index].Sid, input->Sid, input->SidBytes);
        }
        tail = MapCount - index - (found ? 1 : 0);
        if (tail) RtlCopyMemory(next + count - tail, Maps + MapCount - tail, tail * sizeof(*next));
    }
    status = ZwSetValueKey(MapKey, &MapValue, 0, REG_BINARY, next, count * sizeof(*next));
    if (!NT_SUCCESS(status)) {
        if (next) ExFreePoolWithTag(next, MAP_TAG);
        return status;
    }
    if (Maps) ExFreePoolWithTag(Maps, MAP_TAG);
    Maps = next;
    MapCount = count;
    InvalidateIdentityLocked();
    return STATUS_SUCCESS;
}

NTSTATUS Ext2UserMapControl(ULONG code, PVOID buffer, ULONG input, ULONG output, PULONG_PTR bytes)
{
    NTSTATUS status = STATUS_SUCCESS;
    *bytes = 0;
    if (code == EXT4CTL_LIST_USERS) {
        ULONG size;
        if (input) return STATUS_INVALID_PARAMETER;
        ExAcquireResourceSharedLite(&MapLock, TRUE);
        size = MapCount * sizeof(*Maps);
        if (output < size) status = STATUS_BUFFER_TOO_SMALL;
        else {
            if (size) RtlCopyMemory(buffer, Maps, size);
            *bytes = size;
        }
    } else {
        if (input != sizeof(EXT4_USER_MAP) || output) return STATUS_INVALID_PARAMETER;
        ExAcquireResourceExclusiveLite(&MapLock, TRUE);
        status = ChangeMap(buffer, code == EXT4CTL_REMOVE_USER);
    }
    ExReleaseResourceLite(&MapLock);
    return status;
}
