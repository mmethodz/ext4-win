/* SPDX-License-Identifier: GPL-2.0-only
 * Actual production scanner, extracted recovery callbacks/recount and lab
 * encoder, with private memory buffers and a sequential atomic-sector model.
 * This is not a storage-stack, Cache Manager or physical-atomicity test. */
#include "recovery_host.c"
#include "ext4lab_super.h"

typedef struct {
    IMAGE_IO image;
    ULONG Event, Cut, SectorWrites, Flushes, PrimaryWrites;
    ULONG PreflightHomes, PreflightReads, ActualHomes;
    UCHAR *Capture;
    BOOLEAN PreflightComplete, Fenced;
} LAB_IMAGE;
static LAB_IMAGE *Current;

static NTSTATUS Event(VOID)
{
    ++Current->Event;
    if (Current->Cut && Current->Event == Current->Cut) {
        Current->Fenced = TRUE;
        if (Current->Capture)
            RtlCopyMemory(Current->Capture, Current->image.image,
                          (SIZE_T)Current->image.blocks * Current->image.bytes);
        return STATUS_IO_DEVICE_ERROR;
    }
    return STATUS_SUCCESS;
}

NTSTATUS Ext4RawVolumeWrite(PEXT2_VCB Vcb, ULONGLONG block, const VOID *data)
{
    const UCHAR *source = data;
    UCHAR *target;
    ULONG first = 0, count = 8, i;
    UNREFERENCED_PARAMETER(Vcb);
    if (Current->Fenced) return STATUS_IO_DEVICE_ERROR;
    if (!Current->PreflightComplete || block >= Current->image.blocks)
        return STATUS_INVALID_DEVICE_STATE;
    target = Current->image.image + block * 4096;
    if (!block) {
        /* Model the qualified lower writer's first-primary-sector special
         * case, and fail if any other byte would need persistence. */
        if (RtlCompareMemory(target, source, 1024) != 1024 ||
            RtlCompareMemory(target + 1536, source + 1536, 4096 - 1536) != 4096 - 1536)
            return STATUS_NOT_SUPPORTED;
        first = 2; count = 1; ++Current->PrimaryWrites;
    }
    for (i = first; i < first + count; ++i) {
        NTSTATUS status;
        RtlCopyMemory(target + i * 512, source + i * 512, 512);
        ++Current->SectorWrites;
        status = Event();
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

NTSTATUS Ext2FlushDevice(PEXT2_VCB Vcb)
{
    UNREFERENCED_PARAMETER(Vcb);
    if (Current->Fenced) return STATUS_IO_DEVICE_ERROR;
    ++Current->Flushes; return Event();
}

/* Exact production context and callback/recount bodies, extracted at build. */
#include "recovery_context.inc"
#include "recovery_callbacks.inc"
#include "free_counts.inc"

struct ext4_group_desc *ext4_get_group_desc(struct super_block *sb,
    ext4_group_t group, struct buffer_head **out)
{
    struct ext4_sb_info *info = EXT4_SB(sb);
    ULONG groups = (Current->image.blocks + info->s_es->s_blocks_per_group - 1) /
                    info->s_es->s_blocks_per_group;
    ULONGLONG offset = 4096 + (ULONGLONG)group * info->s_desc_size;
    struct buffer_head *bh;
    if (group >= groups || offset + info->s_desc_size > 8192) return NULL;
    bh = HeapAlloc(GetProcessHeap(), 8, sizeof(*bh));
    if (!bh) return NULL;
    *out = bh;
    return (struct ext4_group_desc *)(Current->image.image + offset);
}
#include "recovery_recount.inc"

static int LabRead(PVOID context, unsigned int offset, struct buffer_head **out)
{ UNREFERENCED_PARAMETER(context); return ReadRecoveryLog(&Current->image, offset, out); }
static VOID LabRelease(PVOID context, struct buffer_head *bh)
{ UNREFERENCED_PARAMETER(context); ReleaseRecoveryLog(&Current->image, bh); }
static int LabHome(PVOID context, ULONGLONG block, const VOID *data)
{
    EXT4_RECOVERY_CONTEXT *io = context;
    if (io->Preflight) ++Current->PreflightHomes; else ++Current->ActualHomes;
    return RecoveryWriteHome(context, block, data);
}

/* stats: events,sectors,flushes,primaryWrites,preflightHomes,preflightReads,
 * actualHomes,revokeHits,LabFailure. A cut stops after the selected complete
 * sector/flush, returns failure and captures only that persistent prefix. */
NTSTATUS TestLabRecover(UCHAR *image, ULONG size, const ULONGLONG *map, ULONG n,
                       ULONG cut, UCHAR *capture, ULONG *stats)
{
    LAB_IMAGE state = {0};
    EXT4_RECOVERY_CONTEXT io = {0};
    EXT2_VCB vcb = {0};
    struct ext4_sb_info info = {0};
    EXT4_TX_IO tx = {0};
    struct ext4_recovery_io callbacks = {0};
    journal_t journal = {0};
    UCHAR before[4096], encoded[4096], fs[4096], scratch[4096], log[4096];
    ULONG i, groups;
    NTSTATUS status = STATUS_DISK_CORRUPT_ERROR;
    if (!image || size != 64 * 1024 * 1024 || !map || !n || n >= size / 4096 || !stats)
        return STATUS_INVALID_PARAMETER;
    Current = &state;
    state.image.image = image; state.image.blocks = size / 4096;
    state.image.bytes = 4096; state.image.map = map; state.image.logLength = n;
    state.Cut = cut; state.Capture = capture;
    state.image.isJournal = HeapAlloc(GetProcessHeap(), 8, state.image.blocks * (2 + sizeof(tid_t)));
    if (!state.image.isJournal) return STATUS_INSUFFICIENT_RESOURCES;
    state.image.revoked = state.image.isJournal + state.image.blocks;
    state.image.revokeSequence = (tid_t *)(state.image.revoked + state.image.blocks);
    for (i = 0; i < n; ++i) {
        if (map[i] >= state.image.blocks || state.image.isJournal[map[i]]) goto done;
        state.image.isJournal[map[i]] = TRUE;
    }
    RtlCopyMemory(before, image, 4096);
    RtlCopyMemory(&io.LabBase, image + 1024, 1024);
    status = Ext4LabCheckRecoveryStart(&io.LabBase);
    if (!NT_SUCCESS(status) || !Ext4LabSuperMatches(&io.LabBase) ||
        !(io.LabBase.s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER)) {
        if (NT_SUCCESS(status)) status = STATUS_NOT_SUPPORTED;
        goto done;
    }
    RtlCopyMemory(log, image + map[0] * 4096, 4096);
    status = Ext4CheckJournalFormat(log, 4096, n, FALSE);
    if (!NT_SUCCESS(status)) goto done;
    if (RtlCompareMemory(((journal_superblock_t *)log)->s_uuid, io.LabBase.s_uuid, 16) != 16) {
        status = STATUS_DISK_CORRUPT_ERROR; goto done;
    }
    vcb.BlockSize = 4096; vcb.SuperBlock = &io.LabBase;
    vcb.sb.s_fs_info = &info; info.s_es = &io.LabBase;
    info.s_desc_size = io.LabBase.s_desc_size;
    info.s_csum_seed = crc32c(~0u, io.LabBase.s_uuid, 16);
    io.Vcb = &vcb; io.Count = n; io.Map = (ULONGLONG *)map;
    /* RecoveryHome's binary search requires sorted logical extents. */
    io.Sorted = HeapAlloc(GetProcessHeap(), 0, n * sizeof(*map));
    if (!io.Sorted) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    RtlCopyMemory(io.Sorted, map, n * sizeof(*map));
    RecoverySort(io.Sorted, n);
    io.LabSuper = TRUE; io.LabBeforeBlock = before; io.LabScratch = encoded;
    journal.j_superblock = (journal_superblock_t *)log; journal.j_private = &state.image;
    journal.j_blocksize = 4096; journal.j_maxlen = journal.j_last = n;
    journal.j_first = be32_to_cpu(journal.j_superblock->s_first); journal.j_format_version = 2;
    journal.j_csum_seed = crc32c(~0u, journal.j_superblock->s_uuid, 16);
    callbacks.context = &io; callbacks.read_log = LabRead; callbacks.release = LabRelease;
    callbacks.write_home = LabHome; callbacks.flush = RecoveryFlushInt;
    journal.j_recovery_io = &callbacks;
    io.Preflight = TRUE;
    if (jbd2_journal_recover(&journal)) {
        status = NT_SUCCESS(io.LabFailure) ? STATUS_DISK_CORRUPT_ERROR : io.LabFailure;
        goto done;
    }
    state.PreflightReads = state.image.reads;
    io.Preflight = FALSE; state.PreflightComplete = TRUE;
    if (jbd2_journal_recover(&journal)) {
        status = NT_SUCCESS(io.LabFailure) ? STATUS_DISK_CORRUPT_ERROR : io.LabFailure;
        goto done;
    }
    RtlCopyMemory(fs, image, 4096);
    groups = (state.image.blocks + io.LabBase.s_blocks_per_group - 1) / io.LabBase.s_blocks_per_group;
    status = RecoveryRecount(&vcb, (EXT2_SUPER_BLOCK *)(fs + 1024), groups);
    if (!NT_SUCCESS(status)) goto done;
    tx.Context = &io; tx.BlockBytes = 4096; tx.FsBlocks = state.image.blocks;
    tx.JournalBlocks = n; tx.Write = RecoveryWrite; tx.FlushDevice = RecoveryFlush;
    tx.IsHomeBlock = RecoveryHome; tx.LabSuperBase = &io.LabBase;
    status = STATUS_SUCCESS;
    if (journal.j_superblock->s_start)
        status = Ext4CheckpointRecoveredJournal(&tx, log, journal.j_transaction_sequence, scratch, 4096);
    if (NT_SUCCESS(status)) status = Ext4FinishOrderedVolume(&tx, fs, log, scratch, 4096);
done:
    stats[0] = state.Event; stats[1] = state.SectorWrites; stats[2] = state.Flushes;
    stats[3] = state.PrimaryWrites; stats[4] = state.PreflightHomes;
    stats[5] = state.PreflightReads; stats[6] = state.ActualHomes;
    stats[7] = state.image.revokeHits; stats[8] = (ULONG)io.LabFailure;
    if (io.Sorted) HeapFree(GetProcessHeap(), 0, io.Sorted);
    HeapFree(GetProcessHeap(), 0, state.image.isJournal);
    Current = NULL;
    return status;
}
