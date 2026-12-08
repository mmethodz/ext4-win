/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#ifdef EXT4_LAB_512N_SUPER
struct ext3_super_block;
#endif

typedef struct _EXT4_TX_BLOCK {
    ULONGLONG Home;
    const UCHAR *Image;                 /* immutable full-block image */
} EXT4_TX_BLOCK;

typedef struct _EXT4_TX_IO {
    PVOID Context;
    ULONG BlockBytes;
    ULONG JournalBlocks;               /* verified logical length of the journal inode */
    ULONGLONG FsBlocks;
    NTSTATUS (*Write)(PVOID, BOOLEAN journal, ULONGLONG block, const UCHAR *image);
    NTSTATUS (*FlushDevice)(PVOID);
    BOOLEAN (*IsHomeBlock)(PVOID, ULONGLONG block); /* excludes internal journal blocks */
    ULONGLONG CommitUnixSeconds;
    ULONG CommitNanoseconds;
    volatile LONG State;               /* 0 ready, 1 busy, 2 recovery required, 3 closed */
#ifdef EXT4_LAB_512N_SUPER
    /* Research-only, retained immutable session/recovery baseline. NULL keeps the
     * ordinary protocol. No on-disk marker is used to infer journal origin. */
    const struct ext3_super_block *LabSuperBase;
#endif
} EXT4_TX_IO;

#ifdef EXT4_LAB_512N_SUPER
NTSTATUS Ext4LabCheckRecoveryStart(const struct ext3_super_block *Super);
NTSTATUS Ext4LabValidateSuperImage(const EXT4_TX_IO *Io, const UCHAR *Image, BOOLEAN NeedsRecovery);
/* Original journal bytes remain immutable, including on failure. */
NTSTATUS Ext4LabPrepareRecoveredSuper(const struct ext3_super_block *Baseline,
    const UCHAR *BeforeBlock, const UCHAR *JournalBlock, UCHAR *EncodedBlock, ULONG BlockBytes);
#endif

NTSTATUS Ext4CheckJournalFormat(const UCHAR *super, ULONG blockBytes, ULONG journalBlocks,
        BOOLEAN emptyRequired);

/* The coordinator holds the volume's transaction lock. The ext4 needs-recovery
 * flag is already durable. The journal must be clean. Scratch holds three
 * BlockBytes buffers. Metadata and ordered data are sorted by home block.
 * A failed I/O fences the volume until its on-disk recovery state is examined.
 */
NTSTATUS Ext4CommitOrdered(EXT4_TX_IO *io, UCHAR *journalSuper,
        const EXT4_TX_BLOCK *data, ULONG dataCount, const EXT4_TX_BLOCK *meta, ULONG metaCount,
        UCHAR *scratch, ULONG scratchBytes);

/* The caller has stopped admitting work and drained cached data and all
 * transactions. fsBlock contains the current primary superblock's full
 * filesystem block. Scratch must be a separate full block. */
NTSTATUS Ext4FinishOrderedVolume(EXT4_TX_IO *io, UCHAR *fsBlock, const UCHAR *journalSuper,
        UCHAR *scratch, ULONG scratchBytes);

/* Called exclusively after all JBD2 replay passes succeeded and the home
 * writes were submitted. nextSequence is the scanner's j_transaction_sequence. */
NTSTATUS Ext4CheckpointRecoveredJournal(EXT4_TX_IO *io, UCHAR *journalSuper, ULONG nextSequence,
        UCHAR *scratch, ULONG scratchBytes);
