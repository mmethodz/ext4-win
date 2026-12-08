/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4dir_cursor.h"

NTSTATUS Ext4PeekDirectoryRecord(EXT4_DIR_CURSOR *Cursor, const EXT4_DIR_RECORD **Record,
    ULONG *RecordBytes)
{
    ULONGLONG base;
    ULONG delta, bytes, actual = 0, length;
    const EXT4_DIR_RECORD *entry;
    NTSTATUS status;
    if (!Cursor || !Record || !RecordBytes || !Cursor->Image || !Cursor->Read ||
        (Cursor->BlockBytes != 1024 && Cursor->BlockBytes != 2048 && Cursor->BlockBytes != 4096))
        return STATUS_INVALID_PARAMETER;
    *Record = NULL; *RecordBytes = 0;
    if (Cursor->Position >= Cursor->Size) return STATUS_NO_MORE_FILES;
    base = Cursor->Position & ~((ULONGLONG)Cursor->BlockBytes - 1);
    delta = (ULONG)(Cursor->Position - base);
    bytes = (ULONG)min((ULONGLONG)Cursor->BlockBytes, Cursor->Size - base);
    if (!Cursor->Valid || Cursor->BlockOffset != base) {
        Cursor->Valid = FALSE;
        status = Cursor->Read(Cursor->Context, base, bytes, Cursor->Image, &actual);
        if (!NT_SUCCESS(status)) return status;
        if (actual != bytes) return STATUS_DEVICE_DATA_ERROR;
        Cursor->BlockOffset = base;
        Cursor->Valid = TRUE;
    }
    if ((Cursor->Position & 3) || delta > bytes || bytes - delta < 8)
        return STATUS_DISK_CORRUPT_ERROR;
    entry = (const EXT4_DIR_RECORD *)(Cursor->Image + delta);
    length = entry->RecordLength;
    if (length < 8 || (length & 3) || length > bytes - delta ||
        entry->NameLength > length - 8 || entry->Inode > Cursor->InodesCount ||
        (entry->Inode && !entry->NameLength)) return STATUS_DISK_CORRUPT_ERROR;
    *Record = entry; *RecordBytes = length;
    return STATUS_SUCCESS;
}
