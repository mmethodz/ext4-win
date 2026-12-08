/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"

/* ext4-win, 2026-12-01: caller holds the file's main resource exclusively.
 * Paging I/O from Cc/Mm must never reenter this path. */
NTSTATUS Ext2CoherentRange(PEXT2_FCB Fcb, PLARGE_INTEGER offset, ULONG length, BOOLEAN write)
{
    IO_STATUS_BLOCK iosb = {0};
    ASSERT(ExIsResourceAcquiredExclusiveLite(&Fcb->MainResource));
    if (!Fcb->SectionObject.DataSectionObject || !length)
        return STATUS_SUCCESS;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_CANT_WAIT;
    CcCoherencyFlushAndPurgeCache(&Fcb->SectionObject, offset, length, &iosb,
                                  write ? 0 : CC_FLUSH_AND_PURGE_NO_PURGE);
    /* This informational status means that the requested invalidation failed. */
    return iosb.Status == STATUS_CACHE_PAGE_LOCKED ? STATUS_USER_MAPPED_FILE : iosb.Status;
}
