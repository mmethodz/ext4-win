/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* Reporting only: decoded i_blocks always uses 512-byte sectors, including
 * HUGE_FILE conversion in Ext2DecodeInode. This is ext4 inode-accounted space
 * (possibly EA/extent metadata), not a sum of unique blocks across hard links.
 * Never substitute it for Cache Manager's logical section/allocation bound. */
static __inline NTSTATUS Ext4InodeAccountedSize(const struct inode *Inode, PLARGE_INTEGER Size)
{
    if (!Inode || !Size || !S_ISREG(Inode->i_mode)) return STATUS_INVALID_PARAMETER;
    if (Inode->i_blocks > ((ULONGLONG)MAXLONGLONG >> 9)) return STATUS_FILE_CORRUPT_ERROR;
    Size->QuadPart = (LONGLONG)(Inode->i_blocks << 9);
    return STATUS_SUCCESS;
}

static __inline NTSTATUS Ext4FileReportedAllocation(PEXT2_FCB Fcb, PEXT2_CCB Ccb,
                                                   PLARGE_INTEGER Size)
{
    *Size = Fcb->Header.AllocationSize;
    /* Preserve legacy reparse/special-file reporting. Only an ordinary regular
     * stream gets the new physical-accounting result. */
    if (S_ISREG(Fcb->Inode->i_mode) && (!Ccb || !Ccb->SymLink) &&
        !IsInodeSymLink(&Fcb->Mcb->Inode))
        return Ext4InodeAccountedSize(Fcb->Inode, Size);
    return STATUS_SUCCESS;
}
