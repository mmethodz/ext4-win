/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

typedef struct _EXT4_INODE_CACHE_STATS {
    ULONGLONG Hits, Misses, Stores, RejectedStores, Invalidations, Epoch;
    ULONG Slots, Bytes, Writers;
} EXT4_INODE_CACHE_STATS;

/* VCB creation/destruction are quiescent. Allocation failure is a cache miss,
 * never a mount failure. Cached images contain no token or authorization. */
BOOLEAN Ext4InitializeInodeCache(PEXT2_VCB Vcb);
VOID Ext4DestroyInodeCache(PEXT2_VCB Vcb);
BOOLEAN Ext4GetCachedInode(PEXT2_VCB Vcb, struct inode *Inode);
ULONGLONG Ext4InodeCacheReadEpoch(PEXT2_VCB Vcb);
VOID Ext4CacheVerifiedInode(PEXT2_VCB Vcb, ULONG Number, const VOID *Raw,
    BOOLEAN NeedsAcl, BOOLEAN HasDefaultAcl, ULONGLONG Epoch);

/* A writer holds its epoch guard through physical commit AND clean Cache
 * Manager publication. No cache lock is held across I/O or other resources. */
VOID Ext4BeginInodeCacheWrite(PEXT2_VCB Vcb);
VOID Ext4EndInodeCacheWrite(PEXT2_VCB Vcb);
VOID Ext4InvalidateInodeCache(PEXT2_VCB Vcb);
/* An uncertain transaction permanently disables this mount's cache. */
VOID Ext4PoisonInodeCache(PEXT2_VCB Vcb);
VOID Ext4QueryInodeCacheStats(PEXT2_VCB Vcb, EXT4_INODE_CACHE_STATS *Stats);
