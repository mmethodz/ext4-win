/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4inode_cache.h"

#define EXT4_INODE_CACHE_TAG 'cI4E'
#define EXT4_INODE_CACHE_BUDGET (128 * 1024)
#define EXT4_INODE_CACHE_SLOTS 256

typedef struct _EXT4_INODE_CACHE_ENTRY {
    ULONGLONG Epoch;
    ULONG Number;
    BOOLEAN NeedsAcl;
    BOOLEAN HasDefaultAcl;
    UCHAR Padding[2];
    UCHAR Image[1];
} EXT4_INODE_CACHE_ENTRY;

struct _EXT4_INODE_CACHE {
    EX_PUSH_LOCK Lock;
    ULONGLONG Epoch;
    ULONG Writers, Slots, Stride, Bytes, InodeBytes;
    BOOLEAN Poisoned;
    volatile LONG64 Hits, Misses, Stores, RejectedStores, Invalidations;
    UCHAR Entries[1];
};

static BOOLEAN CacheLive(PEXT2_VCB Vcb)
{
    /* Legacy cached mutation paths do not participate in the epoch protocol.
     * The native build keeps their write guard set even during VolumeTx. */
    return FlagOn(Vcb->Flags, VCB_READ_ONLY_BUILD) && IsVcbInited(Vcb) && IsMounted(Vcb) &&
        !FlagOn(Vcb->Flags, VCB_DEVICE_REMOVED | VCB_DISMOUNT_PENDING | VCB_BEING_CLOSED |
            VCB_BEING_DROPPED | VCB_JOURNAL_RECOVER);
}

static EXT4_INODE_CACHE_ENTRY *Entry(struct _EXT4_INODE_CACHE *Cache, ULONG Number)
{
    ULONG index = (Number * 2654435761u) & (Cache->Slots - 1);
    return (EXT4_INODE_CACHE_ENTRY *)(Cache->Entries + (SIZE_T)index * Cache->Stride);
}

static VOID AdvanceEpoch(struct _EXT4_INODE_CACHE *Cache)
{
    ++Cache->Epoch;
    if (!Cache->Epoch) {
        RtlZeroMemory(Cache->Entries, (SIZE_T)Cache->Slots * Cache->Stride);
        Cache->Epoch = 1;
    }
    ++Cache->Invalidations;
}

BOOLEAN Ext4InitializeInodeCache(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache;
    ULONG slots = EXT4_INODE_CACHE_SLOTS, stride, bytes;
    if (!Vcb || Vcb->InodeCache || !FlagOn(Vcb->Flags, VCB_READ_ONLY_BUILD) ||
        Vcb->InodeSize < 128 || Vcb->InodeSize > 4096) return FALSE;
    stride = (FIELD_OFFSET(EXT4_INODE_CACHE_ENTRY, Image) + Vcb->InodeSize + 7) & ~7u;
    while (slots > 1 && FIELD_OFFSET(struct _EXT4_INODE_CACHE, Entries) +
        (SIZE_T)slots * stride > EXT4_INODE_CACHE_BUDGET) slots >>= 1;
    bytes = FIELD_OFFSET(struct _EXT4_INODE_CACHE, Entries) + slots * stride;
    cache = Ext2AllocatePool(NonPagedPoolNx, bytes, EXT4_INODE_CACHE_TAG);
    if (!cache) return FALSE;
    RtlZeroMemory(cache, bytes);
    cache->Epoch = 1;
    cache->Slots = slots; cache->Stride = stride; cache->Bytes = bytes;
    cache->InodeBytes = Vcb->InodeSize;
    Vcb->InodeCache = cache;
    return TRUE;
}

VOID Ext4DestroyInodeCache(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    Vcb->InodeCache = NULL;
    if (cache) Ext2FreePool(cache, EXT4_INODE_CACHE_TAG);
}

BOOLEAN Ext4GetCachedInode(PEXT2_VCB Vcb, struct inode *Inode)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    EXT4_INODE_CACHE_ENTRY *entry;
    BOOLEAN found = FALSE;
    if (!cache || Vcb->InodeSize != cache->InodeBytes || !Inode || Inode->i_sb != &Vcb->sb || !Inode->i_ino ||
        Inode->i_ino > MAXULONG) return FALSE;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&cache->Lock);
    entry = Entry(cache, (ULONG)Inode->i_ino);
    if (CacheLive(Vcb) && !cache->Poisoned && !cache->Writers &&
        entry->Epoch == cache->Epoch && entry->Number == Inode->i_ino) {
        /* Decode only disk-owned scalar fields. Never share i_priv, extent
         * caches, superblock pointers or reference/lock state among aliases. */
        Ext2DecodeInode(Inode, (struct ext4_inode *)entry->Image);
        Inode->i_needs_acl = entry->NeedsAcl;
        Inode->i_has_default_acl = entry->HasDefaultAcl;
        found = TRUE;
        InterlockedIncrement64(&cache->Hits);
    } else InterlockedIncrement64(&cache->Misses);
    ExReleasePushLockShared(&cache->Lock);
    KeLeaveCriticalRegion();
    return found;
}

ULONGLONG Ext4InodeCacheReadEpoch(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    ULONGLONG epoch = 0;
    if (!cache) return 0;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&cache->Lock);
    if (CacheLive(Vcb) && !cache->Poisoned && !cache->Writers) epoch = cache->Epoch;
    ExReleasePushLockShared(&cache->Lock);
    KeLeaveCriticalRegion();
    return epoch;
}

VOID Ext4CacheVerifiedInode(PEXT2_VCB Vcb, ULONG Number, const VOID *Raw,
    BOOLEAN NeedsAcl, BOOLEAN HasDefaultAcl, ULONGLONG Epoch)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    EXT4_INODE_CACHE_ENTRY *entry;
    if (!cache || Vcb->InodeSize != cache->InodeBytes || !Raw || !Number || !Epoch) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&cache->Lock);
    if (CacheLive(Vcb) && !cache->Poisoned && !cache->Writers && cache->Epoch == Epoch) {
        entry = Entry(cache, Number);
        RtlCopyMemory(entry->Image, Raw, cache->InodeBytes);
        entry->Number = Number; entry->NeedsAcl = NeedsAcl; entry->Epoch = Epoch;
        entry->HasDefaultAcl = HasDefaultAcl;
        ++cache->Stores;
    } else ++cache->RejectedStores;
    ExReleasePushLockExclusive(&cache->Lock);
    KeLeaveCriticalRegion();
}

VOID Ext4BeginInodeCacheWrite(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    if (!cache) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&cache->Lock);
    if (cache->Writers == MAXULONG) cache->Poisoned = TRUE;
    else ++cache->Writers;
    AdvanceEpoch(cache);
    ExReleasePushLockExclusive(&cache->Lock);
    KeLeaveCriticalRegion();
}

VOID Ext4EndInodeCacheWrite(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    if (!cache) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&cache->Lock);
    if (cache->Writers) --cache->Writers;
    else cache->Poisoned = TRUE;
    AdvanceEpoch(cache);
    ExReleasePushLockExclusive(&cache->Lock);
    KeLeaveCriticalRegion();
}

VOID Ext4InvalidateInodeCache(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache = Vcb->InodeCache;
    if (!cache) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&cache->Lock);
    AdvanceEpoch(cache);
    ExReleasePushLockExclusive(&cache->Lock);
    KeLeaveCriticalRegion();
}

VOID Ext4PoisonInodeCache(PEXT2_VCB Vcb)
{
    struct _EXT4_INODE_CACHE *cache;
    if (!Vcb || !(cache = Vcb->InodeCache)) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&cache->Lock);
    cache->Poisoned = TRUE;
    AdvanceEpoch(cache);
    ExReleasePushLockExclusive(&cache->Lock);
    KeLeaveCriticalRegion();
}

VOID Ext4QueryInodeCacheStats(PEXT2_VCB Vcb, EXT4_INODE_CACHE_STATS *Stats)
{
    struct _EXT4_INODE_CACHE *cache;
    if (!Stats) return;
    RtlZeroMemory(Stats, sizeof(*Stats));
    if (!Vcb || !(cache = Vcb->InodeCache)) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&cache->Lock);
    Stats->Hits = cache->Hits; Stats->Misses = cache->Misses;
    Stats->Stores = cache->Stores; Stats->RejectedStores = cache->RejectedStores;
    Stats->Invalidations = cache->Invalidations; Stats->Epoch = cache->Epoch;
    Stats->Slots = cache->Slots; Stats->Bytes = cache->Bytes; Stats->Writers = cache->Writers;
    ExReleasePushLockExclusive(&cache->Lock);
    KeLeaveCriticalRegion();
}
