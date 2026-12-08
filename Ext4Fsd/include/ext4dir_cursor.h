/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

typedef struct _EXT4_DIR_RECORD {
    ULONG Inode;
    USHORT RecordLength;
    UCHAR NameLength, FileType;
    UCHAR Name[1];
} EXT4_DIR_RECORD;

typedef struct _EXT4_DIR_CURSOR {
    ULONGLONG Size, Position, BlockOffset;
    ULONG BlockBytes, InodesCount;
    UCHAR *Image;
    PVOID Context;
    NTSTATUS (*Read)(PVOID Context, ULONGLONG Offset, ULONG Bytes, UCHAR *Buffer, ULONG *Actual);
    BOOLEAN Valid;
} EXT4_DIR_CURSOR;

/* A peek leaves Position unchanged, including on overflow in the consumer.
 * Record points into Image until the next block fetch. Caller owns Image. */
NTSTATUS Ext4PeekDirectoryRecord(EXT4_DIR_CURSOR *Cursor, const EXT4_DIR_RECORD **Record,
    ULONG *RecordBytes);
