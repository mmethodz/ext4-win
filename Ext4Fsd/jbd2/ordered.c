/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4tx.h"
#ifdef EXT4_LAB_512N_SUPER
#include "ext4lab_super.h"

NTSTATUS Ext4LabCheckRecoveryStart(const EXT2_SUPER_BLOCK *Super)
{
    EXT2_SUPER_BLOCK same;
    if (!Super) return STATUS_INVALID_PARAMETER;
    if (!Ext4LabSuperMatches(Super)) return STATUS_SUCCESS;
    if (!ext4_superblock_csum_verify((PEXT2_SUPER_BLOCK)Super)) return STATUS_DISK_CORRUPT_ERROR;
    /* A dirty primary is eligibility for preflight, never proof that its
     * journal has this encoding. Original payloads are checked separately. */
    if (Super->s_log_block_size != 2 || Super->s_last_orphan) return STATUS_NOT_SUPPORTED;
    RtlCopyMemory(&same, Super, sizeof(same));
    return Ext4LabEncodeSuperTransition(Super, &same);
}

static BOOLEAN LabRangesOverlap(const VOID *a, ULONG aBytes, const VOID *b, ULONG bBytes)
{
    ULONG_PTR x = (ULONG_PTR)a, y = (ULONG_PTR)b;
    return x >= y ? x - y < bBytes : y - x < aBytes;
}

NTSTATUS Ext4LabPrepareRecoveredSuper(const EXT2_SUPER_BLOCK *Baseline,
    const UCHAR *BeforeBlock, const UCHAR *JournalBlock, UCHAR *EncodedBlock, ULONG BlockBytes)
{
    EXT2_SUPER_BLOCK encoded;
    const EXT2_SUPER_BLOCK *original;
    NTSTATUS status;
    ULONG primary = SUPER_BLOCK_OFFSET;
    if (!Baseline || !BeforeBlock || !JournalBlock || !EncodedBlock || BlockBytes != 4096)
        return STATUS_INVALID_PARAMETER;
    if (LabRangesOverlap(EncodedBlock, BlockBytes, BeforeBlock, BlockBytes) ||
        LabRangesOverlap(EncodedBlock, BlockBytes, JournalBlock, BlockBytes) ||
        LabRangesOverlap(EncodedBlock, BlockBytes, Baseline, sizeof(*Baseline)))
        return STATUS_INVALID_PARAMETER;
    if (!(Baseline->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) ||
        RtlCompareMemory(BeforeBlock + primary, Baseline, sizeof(*Baseline)) != sizeof(*Baseline))
        return STATUS_INVALID_DEVICE_STATE;
    if (Baseline->s_log_block_size != 2 || Baseline->s_last_orphan) return STATUS_NOT_SUPPORTED;
    if (RtlCompareMemory(BeforeBlock, JournalBlock, primary) != primary ||
        RtlCompareMemory(BeforeBlock + primary + sizeof(encoded), JournalBlock + primary + sizeof(encoded),
                        BlockBytes - primary - sizeof(encoded)) != BlockBytes - primary - sizeof(encoded))
        return STATUS_NOT_SUPPORTED;
    original = (const EXT2_SUPER_BLOCK *)(JournalBlock + primary);
    if (!(original->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER)) return STATUS_NOT_SUPPORTED;
    RtlCopyMemory(&encoded, original, sizeof(encoded));
    /* The scanner validated the ORIGINAL JBD2 tag before this callback. The
     * encoder additionally validates its ext4 CRC before any transformation.
     * Meaningful second-half changes are unsupported, never discarded. */
    status = Ext4LabEncodeSuperTransition(Baseline, &encoded);
    if (!NT_SUCCESS(status)) return status;
    RtlCopyMemory(EncodedBlock, JournalBlock, BlockBytes);
    RtlCopyMemory(EncodedBlock + primary, &encoded, sizeof(encoded));
    return STATUS_SUCCESS;
}

NTSTATUS Ext4LabValidateSuperImage(const EXT4_TX_IO *Io, const UCHAR *Image, BOOLEAN NeedsRecovery)
{
    EXT2_SUPER_BLOCK encoded;
    const EXT2_SUPER_BLOCK *candidate;
    NTSTATUS status;
    if (!Io || !Image) return STATUS_INVALID_PARAMETER;
    if (!Io->LabSuperBase) return STATUS_SUCCESS;
    if (Io->BlockBytes != 4096) return STATUS_NOT_SUPPORTED;
    candidate = (const EXT2_SUPER_BLOCK *)(Image + SUPER_BLOCK_OFFSET % Io->BlockBytes);
    if (!!(candidate->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) != !!NeedsRecovery)
        return STATUS_INVALID_DEVICE_STATE;
    RtlCopyMemory(&encoded, candidate, sizeof(encoded));
    status = Ext4LabEncodeSuperTransition(Io->LabSuperBase, &encoded);
    if (!NT_SUCCESS(status)) return status;
    /* Require the caller's exact immutable payload to be encoded already.
     * Never repair it after JBD2 has checksummed or committed different bytes. */
    return RtlCompareMemory(&encoded, candidate, sizeof(encoded)) == sizeof(encoded) ?
        STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}
#endif

static ULONG ReadBe32(const UCHAR *p)
{
    return RtlUlongByteSwap(*(UNALIGNED const ULONG *)p);
}
static VOID PutBe32(UCHAR *p, ULONG value)
{
    *(UNALIGNED ULONG *)p = RtlUlongByteSwap(value);
}
static VOID PutBe16(UCHAR *p, USHORT value)
{
    *(UNALIGNED USHORT *)p = RtlUshortByteSwap(value);
}

static BOOLEAN ValidBlocks(const EXT4_TX_IO *io, const EXT4_TX_BLOCK *blocks, ULONG count)
{
    ULONG i;
    if (count && !blocks) return FALSE;
    for (i = 0; i < count; ++i) {
        if (!blocks[i].Image || blocks[i].Home >= io->FsBlocks ||
            (i && blocks[i-1].Home >= blocks[i].Home) ||
            !io->IsHomeBlock(io->Context, blocks[i].Home)) return FALSE;
    }
    return TRUE;
}

static NTSTATUS WriteHomes(const EXT4_TX_IO *io, const EXT4_TX_BLOCK *images, ULONG count)
{
    ULONG i;
    for (i = 0; i < count; ++i) {
        NTSTATUS status = io->Write(io->Context, FALSE, images[i].Home, images[i].Image);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

static VOID Header(UCHAR *block, ULONG size, ULONG kind, ULONG seq)
{
    RtlZeroMemory(block, size);
    PutBe32(block, JBD2_MAGIC_NUMBER);
    PutBe32(block + 4, kind);
    PutBe32(block + 8, seq);
}

static NTSTATUS JournalBoundary(const EXT4_TX_IO *io, UCHAR *super, ULONG seq, ULONG start, BOOLEAN checksummed)
{
    NTSTATUS status;
    PutBe32(super + 24, seq);
    PutBe32(super + 28, start);
    if (checksummed) {
        PutBe32(super + 252, 0);
        PutBe32(super + 252, crc32c(~0u, super, 1024));
    }
    status = io->Write(io->Context, TRUE, 0, super);
    return NT_SUCCESS(status) ? io->FlushDevice(io->Context) : status;
}

/* A conservative synchronous checkpoint leaves no older transaction alive when
 * a new one starts. This removes cross-transaction revoke and ring-reuse races.
 * The logical file allocator must coalesce changes within each supplied batch.
 */
NTSTATUS Ext4CheckJournalFormat(const UCHAR *super, ULONG blockBytes, ULONG journalBlocks, BOOLEAN emptyRequired)
{
    ULONG first, limit, features, checksums;
    if (!super || (blockBytes != 1024 && blockBytes != 2048 && blockBytes != 4096))
        return STATUS_INVALID_PARAMETER;
    first = ReadBe32(super + 20); limit = ReadBe32(super + 16); features = ReadBe32(super + 40);
    checksums = features & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3);
    if (ReadBe32(super) != JBD2_MAGIC_NUMBER || ReadBe32(super + 4) != JBD2_SUPERBLOCK_V2 ||
        ReadBe32(super + 12) != blockBytes || !first || first >= limit || limit > journalBlocks ||
        ReadBe32(super + 32) || ReadBe32(super + 64) != 1) return STATUS_DISK_CORRUPT_ERROR;
    if (ReadBe32(super + 28)) {
        if (ReadBe32(super + 28) < first || ReadBe32(super + 28) >= limit) return STATUS_DISK_CORRUPT_ERROR;
        if (emptyRequired) return STATUS_VOLUME_DIRTY;
    }
    if (ReadBe32(super + 36) || ReadBe32(super + 44) ||
        (features & ~(JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_64BIT |
                      JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3))) return STATUS_NOT_SUPPORTED;
    if (checksums == (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)) return STATUS_DISK_CORRUPT_ERROR;
    if (checksums) {
        ULONG zero = 0, checksum;
        if (super[80] != JBD2_CRC32C_CHKSUM) return STATUS_NOT_SUPPORTED;
        checksum = crc32c(~0u, super, 252);
        checksum = crc32c(checksum, (const UCHAR *)&zero, sizeof(zero));
        if (crc32c(checksum, super + 256, 1024 - 256) != ReadBe32(super + 252)) return STATUS_DISK_CORRUPT_ERROR;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS CommitBatch(const EXT4_TX_IO *io, UCHAR *journalSuper,
        const EXT4_TX_BLOCK *data, ULONG dataCount, const EXT4_TX_BLOCK *meta, ULONG metaCount,
        UCHAR *scratch, ULONG scratchBytes, BOOLEAN *started)
{
    ULONG bs, first, limit, features, seq, tagBytes, maxTags, uidSeed, seqSeed;
    ULONG i, j, cursor, base, n, k, off;
    BOOLEAN csum, v3, wide;
    UCHAR *super, *desc, *escaped;
    NTSTATUS status;
    C_ASSERT(sizeof(journal_superblock_t) == 1024);
    C_ASSERT(FIELD_OFFSET(journal_superblock_t, s_checksum) == 252);
    if (!io || !journalSuper || !scratch || !io->Write || !io->FlushDevice || !io->IsHomeBlock ||
        !metaCount || io->CommitNanoseconds >= 1000000000) return STATUS_INVALID_PARAMETER;
    bs = io->BlockBytes;
    if ((bs != 1024 && bs != 2048 && bs != 4096) || scratchBytes < 3 * bs)
        return STATUS_INVALID_PARAMETER;
    super = scratch; desc = scratch + bs; escaped = desc + bs;
    RtlCopyMemory(super, journalSuper, bs);
    status = Ext4CheckJournalFormat(super, bs, io->JournalBlocks, TRUE);
    if (!NT_SUCCESS(status)) return status;
    first = ReadBe32(super + 20); limit = ReadBe32(super + 16);
    features = ReadBe32(super + 40);
    wide = !!(features & JBD2_FEATURE_INCOMPAT_64BIT);
    v3 = !!(features & JBD2_FEATURE_INCOMPAT_CSUM_V3);
    csum = v3 || (features & JBD2_FEATURE_INCOMPAT_CSUM_V2);
    if (!ValidBlocks(io, data, dataCount) || !ValidBlocks(io, meta, metaCount))
        return STATUS_INVALID_PARAMETER;
#ifdef EXT4_LAB_512N_SUPER
    if (io->LabSuperBase) {
        for (i = 0; i < dataCount; ++i)
            if (data[i].Home == SUPER_BLOCK_OFFSET / bs) return STATUS_NOT_SUPPORTED;
        for (i = 0; i < metaCount; ++i) {
            if (meta[i].Home != SUPER_BLOCK_OFFSET / bs) continue;
            status = Ext4LabValidateSuperImage(io, meta[i].Image, TRUE);
            if (!NT_SUCCESS(status)) return status;
        }
    }
#endif
    if (!wide && meta[metaCount-1].Home > MAXULONG) return STATUS_NOT_SUPPORTED;
    for (i = 0, j = 0; i < dataCount && j < metaCount;) {
        if (data[i].Home == meta[j].Home) return STATUS_INVALID_PARAMETER;
        if (data[i].Home < meta[j].Home) ++i; else ++j;
    }
    tagBytes = v3 ? 16 : (wide ? 12 : 8);
    /* Checksum-v2 retains the extra two tag bytes used by Linux journal_tag_bytes(). */
    if (csum && !v3) tagBytes += 2;
    maxTags = (bs - 12 - 16 - (csum ? 4 : 0)) / tagBytes;
    {
        ULONGLONG required = (ULONGLONG)metaCount + 1 + (1 + (metaCount-1) / maxTags);
        ULONG maxTransaction = ReadBe32(super + 72), maxPayload = ReadBe32(super + 76);
        if (required > (ULONGLONG)limit - first || (maxTransaction && required > maxTransaction) ||
            (maxPayload && metaCount > maxPayload)) return STATUS_LOG_FILE_FULL;
    }
    seq = ReadBe32(super + 24);
    uidSeed = crc32c(~0u, super + 48, 16);
    seqSeed = crc32c(uidSeed, super + 24, 4);
    *started = TRUE;
    status = JournalBoundary(io, super, seq, first, csum);
    if (!NT_SUCCESS(status)) return status;
    status = WriteHomes(io, data, dataCount);
    if (!NT_SUCCESS(status)) return status;
    cursor = first;
    for (base = 0; base < metaCount; base += n) {
        ULONG descriptorBlock = cursor++;
        n = metaCount - base;
        if (n > maxTags) n = maxTags;
        Header(desc, bs, JBD2_DESCRIPTOR_BLOCK, seq);
        off = 12;
        for (k = 0; k < n; ++k) {
            const EXT4_TX_BLOCK *change = &meta[base+k];
            const UCHAR *payload = change->Image;
            ULONG flags = k ? JBD2_FLAG_SAME_UUID : 0;
            ULONG checksum;
            if (k + 1 == n) flags |= JBD2_FLAG_LAST_TAG;
            if (ReadBe32(payload) == JBD2_MAGIC_NUMBER) {
                RtlCopyMemory(escaped, payload, bs);
                PutBe32(escaped, 0);
                payload = escaped;
                flags |= JBD2_FLAG_ESCAPE;
            }
            checksum = csum ? crc32c(seqSeed, payload, bs) : 0;
            PutBe32(desc + off, (ULONG)change->Home);
            if (v3) {
                PutBe32(desc + off + 4, flags);
                PutBe32(desc + off + 8, (ULONG)(change->Home >> 32));
                PutBe32(desc + off + 12, checksum);
            } else {
                PutBe16(desc + off + 4, (USHORT)checksum);
                PutBe16(desc + off + 6, (USHORT)flags);
                if (wide) PutBe32(desc + off + 8, (ULONG)(change->Home >> 32));
            }
            off += tagBytes;
            if (!k) { RtlCopyMemory(desc + off, super + 48, 16); off += 16; }
            status = io->Write(io->Context, TRUE, cursor++, payload);
            if (!NT_SUCCESS(status)) return status;
        }
        if (csum) PutBe32(desc + bs - 4, crc32c(uidSeed, desc, bs));
        status = io->Write(io->Context, TRUE, descriptorBlock, desc);
        if (!NT_SUCCESS(status)) return status;
    }
    status = io->FlushDevice(io->Context);   /* ordered data and all log payloads durable */
    if (!NT_SUCCESS(status)) return status;
    Header(desc, bs, JBD2_COMMIT_BLOCK, seq);
    PutBe32(desc + FIELD_OFFSET(struct commit_header, h_commit_sec), (ULONG)(io->CommitUnixSeconds >> 32));
    PutBe32(desc + FIELD_OFFSET(struct commit_header, h_commit_sec) + 4, (ULONG)io->CommitUnixSeconds);
    PutBe32(desc + FIELD_OFFSET(struct commit_header, h_commit_nsec), io->CommitNanoseconds);
    if (csum) PutBe32(desc + 16, crc32c(uidSeed, desc, bs));
    status = io->Write(io->Context, TRUE, cursor, desc);
    if (!NT_SUCCESS(status)) return status;
    status = io->FlushDevice(io->Context);   /* never checkpoint before commit is durable */
    if (!NT_SUCCESS(status)) return status;
    status = WriteHomes(io, meta, metaCount);
    if (!NT_SUCCESS(status)) return status;
    status = io->FlushDevice(io->Context);
    if (!NT_SUCCESS(status)) return status;
    status = JournalBoundary(io, super, seq + 1, 0, csum);
    if (NT_SUCCESS(status)) RtlCopyMemory(journalSuper, super, bs);
    return status;
}

NTSTATUS Ext4CommitOrdered(EXT4_TX_IO *io, UCHAR *journalSuper,
        const EXT4_TX_BLOCK *data, ULONG dataCount, const EXT4_TX_BLOCK *meta, ULONG metaCount,
        UCHAR *scratch, ULONG scratchBytes)
{
    BOOLEAN started = FALSE;
    NTSTATUS status;
    LONG prior;
    if (!io) return STATUS_INVALID_PARAMETER;
    prior = InterlockedCompareExchange(&io->State, 1, 0);
    if (prior == 3) return STATUS_VOLUME_DISMOUNTED;
    if (prior) return prior == 2 ? STATUS_VOLUME_DIRTY : STATUS_DEVICE_BUSY;
    status = CommitBatch(io, journalSuper, data, dataCount, meta, metaCount, scratch, scratchBytes, &started);
    InterlockedExchange(&io->State, (started && !NT_SUCCESS(status)) ? 2 : 0);
    return status;
}

NTSTATUS Ext4FinishOrderedVolume(EXT4_TX_IO *io, UCHAR *fsBlock, const UCHAR *journalSuper,
        UCHAR *scratch, ULONG scratchBytes)
{
    ULONG bs, home;
    LONG prior, next = 0;
    PEXT2_SUPER_BLOCK sb;
    EXT2_MOUNT_GEOMETRY geometry;
    NTSTATUS status;
    if (!io || !fsBlock || !journalSuper || !scratch || scratch == fsBlock || !io->Write ||
        !io->IsHomeBlock || !io->FlushDevice) return STATUS_INVALID_PARAMETER;
    bs = io->BlockBytes;
    if ((bs != 1024 && bs != 2048 && bs != 4096) || scratchBytes < bs ||
        !io->FsBlocks || io->FsBlocks > MAXLONGLONG / bs) return STATUS_INVALID_PARAMETER;
    prior = InterlockedCompareExchange(&io->State, 1, 0);
    if (prior == 3) return STATUS_VOLUME_DISMOUNTED;
    if (prior) return prior == 2 ? STATUS_VOLUME_DIRTY : STATUS_DEVICE_BUSY;
    status = Ext4CheckJournalFormat(journalSuper, bs, io->JournalBlocks, TRUE);
    if (!NT_SUCCESS(status)) goto done;
    home = SUPER_BLOCK_OFFSET / bs;
    RtlCopyMemory(scratch, fsBlock, bs);
    sb = (PEXT2_SUPER_BLOCK)(scratch + SUPER_BLOCK_OFFSET % bs);
    if (!(sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) || !io->IsHomeBlock(io->Context, home)) {
        status = STATUS_INVALID_DEVICE_STATE;
        goto done;
    }
    status = Ext4SetRecoveryFlag(sb, FALSE);
    if (!NT_SUCCESS(status)) goto done;
#ifdef EXT4_LAB_512N_SUPER
    if (io->LabSuperBase) {
        status = Ext4LabEncodeSuperTransition(io->LabSuperBase, sb);
        if (!NT_SUCCESS(status)) goto done;
        status = Ext4LabValidateSuperImage(io, scratch, FALSE);
        if (!NT_SUCCESS(status)) goto done;
    }
#endif
    status = Ext2CheckMount(sb, 512, (LONGLONG)(io->FsBlocks * bs), &geometry);
    if (!NT_SUCCESS(status)) goto done;
    if (geometry.ReadOnly || geometry.BlockSize != bs || ext3_blocks_count(sb) != io->FsBlocks) {
        status = STATUS_NOT_SUPPORTED;
        goto done;
    }
    next = 2;  /* Any failed barrier or write requires re-reading the volume. */
    status = io->FlushDevice(io->Context);
    if (NT_SUCCESS(status)) status = io->Write(io->Context, FALSE, home, scratch);
    if (NT_SUCCESS(status)) status = io->FlushDevice(io->Context);
    if (NT_SUCCESS(status)) {
        RtlCopyMemory(fsBlock, scratch, bs);
        next = 3;
    }
done:
    InterlockedExchange(&io->State, next);
    return status;
}

NTSTATUS Ext4CheckpointRecoveredJournal(EXT4_TX_IO *io, UCHAR *journalSuper, ULONG nextSequence,
        UCHAR *scratch, ULONG scratchBytes)
{
    ULONG bs, count, features;
    NTSTATUS status;
    LONG prior, next = 0;
    if (!io || !journalSuper || !scratch || scratch == journalSuper || !io->Write || !io->FlushDevice)
        return STATUS_INVALID_PARAMETER;
#ifdef EXT4_LAB_512N_SUPER
    /* Only preflight/replay retains a dirty baseline. A clean-start writer
     * session cannot claim recovered-journal ownership. */
    if (io->LabSuperBase) {
        if (!(io->LabSuperBase->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) || io->BlockBytes != 4096)
            return STATUS_NOT_SUPPORTED;
        status = Ext4LabCheckRecoveryStart(io->LabSuperBase);
        if (!NT_SUCCESS(status)) return status;
    }
#endif
    bs = io->BlockBytes;
    if ((bs != 1024 && bs != 2048 && bs != 4096) || scratchBytes < bs) return STATUS_INVALID_PARAMETER;
    prior = InterlockedCompareExchange(&io->State, 1, 0);
    if (prior == 3) return STATUS_VOLUME_DISMOUNTED;
    if (prior) return prior == 2 ? STATUS_VOLUME_DIRTY : STATUS_DEVICE_BUSY;
    status = Ext4CheckJournalFormat(journalSuper, bs, io->JournalBlocks, FALSE);
    if (!NT_SUCCESS(status)) goto done;
    count = nextSequence - ReadBe32(journalSuper + 24);
    if (!ReadBe32(journalSuper + 28) || !count || count > ReadBe32(journalSuper + 16)) {
        status = STATUS_INVALID_PARAMETER;
        goto done;
    }
    RtlCopyMemory(scratch, journalSuper, bs);
    features = ReadBe32(scratch + 40);
    next = 2;
    status = io->FlushDevice(io->Context);
    if (NT_SUCCESS(status))
        status = JournalBoundary(io, scratch, nextSequence, 0,
            !!(features & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)));
    if (NT_SUCCESS(status)) {
        RtlCopyMemory(journalSuper, scratch, bs);
        next = 0;
    }
done:
    InterlockedExchange(&io->State, next);
    return status;
}
