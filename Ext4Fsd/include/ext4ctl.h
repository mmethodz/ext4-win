/* SPDX-License-Identifier: GPL-2.0-only
 * Shared x64 control ABI. Include ntifs.h or windows.h and winioctl.h first.
 * The registry value uses the same fixed-size mapping records as the IOCTLs.
 */
#pragma once

#define EXT4CTL_SET_USER CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a0, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define EXT4CTL_LIST_USERS CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a1, METHOD_BUFFERED, FILE_READ_ACCESS)
#define EXT4CTL_REMOVE_USER CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a2, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define EXT4CTL_LIST_VOLUMES CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a3, METHOD_BUFFERED, FILE_READ_ACCESS)
#define EXT4CTL_VOLUME_INFO CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a4, METHOD_BUFFERED, FILE_READ_ACCESS)
#define EXT4CTL_TEMP_LETTER CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a5, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define EXT4CTL_REQUEST_WRITE CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a6, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define EXT4CTL_BEGIN_WRITE CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a7, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define EXT4CTL_WRITE_DIAGNOSTICS CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a8, METHOD_BUFFERED, FILE_READ_ACCESS)
#define EXT4CTL_CACHE_STATS CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x9a9, METHOD_BUFFERED, FILE_READ_ACCESS)

/* Versioned read-only volume diagnostic. Contains integer counters only.
 * A mount without an allocated inode cache reports zero counters/slots/bytes. */
typedef struct _EXT4_CACHE_STATS {
    ULONG Version;
    ULONG Size;
    ULONGLONG Hits, Misses, Stores, RejectedStores, Invalidations, Epoch;
    ULONG Slots, Bytes, Writers, Reserved;
} EXT4_CACHE_STATS;

#define EXT4_DIAG_REQUESTED 1u
#define EXT4_DIAG_MOUNT_GEOMETRY 2u
#define EXT4_DIAG_RECOVERY 3u
#define EXT4_DIAG_JOURNAL_START 4u
#define EXT4_DIAG_ATOMIC_GEOMETRY 5u
#define EXT4_DIAG_ATOMIC_READ 6u
#define EXT4_DIAG_ATOMIC_WRITE 7u
#define EXT4_DIAG_COMPLETE 8u

/* Version 1 keeps the fixed record layout. Old drivers leave Reserved zero. */
#define EXT4_DIAG_REASON_NONE 0u
#define EXT4_DIAG_REASON_CHECKSUM_ATOMIC_TOO_SMALL 1u
#define EXT4_DIAG_CHECKSUM_SUPERBLOCK_BYTES 1024u

typedef struct _EXT4_WRITE_DIAGNOSTIC {
    ULONG Version;
    ULONG Phase;
    LONG Status;
    ULONG BlockBytes;
    ULONG SectorBytes;
    ULONG TransferBytes;
    ULONG AlignmentMask;
    ULONG Reserved; /* EXT4_DIAG_REASON_*; zero means unspecified/legacy. */
    ULONGLONG ByteOffset;
    ULONGLONG PartitionOffset;
    ULONGLONG PartitionBytes;
    GUID PartitionId;
} EXT4_WRITE_DIAGNOSTIC;

typedef struct _EXT4_WRITE_REQUEST {
    GUID PartitionId;
    UCHAR ExpectedUuid[16];
} EXT4_WRITE_REQUEST;

#define EXT4CTL_MAX_USERS 1024u
#define EXT4CTL_NO_ID 0xffffffffu
#define EXT4CTL_VOLUME_SIGNATURE 0x31563445u   /* E4V1 */
#define EXT4CTL_SID_BYTES 68u

typedef struct _EXT4_IDS {
    ULONG Uid;
    ULONG Gid;
} EXT4_IDS;

typedef struct _EXT4_USER_MAP {
    EXT4_IDS Ids;
    ULONG SidBytes;
    UCHAR Sid[EXT4CTL_SID_BYTES];
} EXT4_USER_MAP;

typedef struct _EXT4_VOLUME_ROW {
    ULONG Signature;
    ULONG DiskNumber;          /* MAXULONG if the storage stack has no disk number */
    ULONG PartitionNumber;
    ULONG BlockBytes;
    ULONG ReadOnly;
    UCHAR Uuid[16];            /* ext4 byte order */
    ULONG TemporaryLetter;    /* ASCII A-Z, zero when absent */
} EXT4_VOLUME_ROW;
