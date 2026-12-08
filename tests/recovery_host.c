/* SPDX-License-Identifier: GPL-2.0-only
 * Image-backed buffers for the driver's compiled, unmodified-in-test JBD2
 * scanner. All writes are confined to the caller's private memory mapping. */
#include "ext2fs.h"
#include "ext4tx.h"

__declspec(dllimport) PVOID WINAPI GetProcessHeap(VOID);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(PVOID, DWORD, PVOID);

typedef struct {
    UCHAR *image, *isJournal, *revoked;
    ULONG blocks, bytes, logLength, writes, revokeHits, reads, lastLog;
    LONG captureAfter;
    ULONG barriers;
    UCHAR *snapshot;
    const ULONGLONG *map;
    tid_t *revokeSequence;
    struct block_device logDevice, homeDevice;
} IMAGE_IO;

struct buffer_head *__getblk(struct block_device *dev, sector_t block, unsigned long size)
{
    IMAGE_IO *io = dev->bd_priv;
    struct buffer_head *bh;
    if (size != io->bytes || block >= io->blocks ||
        (dev == &io->homeDevice && io->isJournal[block])) return NULL;
    if (dev == &io->logDevice) io->reads++;
    bh = HeapAlloc(GetProcessHeap(), 8, sizeof(*bh));
    if (!bh) return NULL;
    bh->b_private = io;
    bh->b_data = (char *)io->image + block * size;
    bh->b_size = size;
    bh->b_blocknr = block;
    set_buffer_uptodate(bh);
    return bh;
}
void __brelse(struct buffer_head *bh) { HeapFree(GetProcessHeap(), 0, bh); }
void __wait_on_buffer(struct buffer_head *bh) { UNREFERENCED_PARAMETER(bh); }
void __lock_buffer(struct buffer_head *bh) { set_buffer_locked(bh); }
void unlock_buffer(struct buffer_head *bh) { clear_buffer_locked(bh); }
void ll_rw_block(int op, int n, struct buffer_head *bh[]) { UNREFERENCED_PARAMETER(op); UNREFERENCED_PARAMETER(n); UNREFERENCED_PARAMETER(bh); }
void mark_buffer_dirty(struct buffer_head *bh)
{
    IMAGE_IO *io = bh->b_private;
    io->writes++;
    if (io->snapshot && io->captureAfter > 0 && (ULONG)io->captureAfter == io->writes)
        RtlCopyMemory(io->snapshot, io->image, (SIZE_T)io->blocks * io->bytes);
}
int sync_blockdev(struct block_device *dev) { UNREFERENCED_PARAMETER(dev); return 0; }
int jbd2_journal_bmap(journal_t *j, ULONG offset, ULONGLONG *block)
{
    IMAGE_IO *io = j->j_private;
    if (offset >= io->logLength) return -EIO;
    io->lastLog = offset;
    *block = io->map[offset];
    return 0;
}
int jbd2_journal_set_revoke(journal_t *j, ULONGLONG block, tid_t seq)
{
    IMAGE_IO *io = j->j_private;
    if (block >= io->blocks) return -EIO;
    if (!io->revoked[block] || tid_gt(seq, io->revokeSequence[block])) io->revokeSequence[block] = seq;
    io->revoked[block] = TRUE;
    return 0;
}
int jbd2_journal_test_revoke(journal_t *j, ULONGLONG block, tid_t seq)
{
    IMAGE_IO *io = j->j_private;
    if (block >= io->blocks || !io->revoked[block] || tid_gt(seq, io->revokeSequence[block])) return 0;
    io->revokeHits++;
    return 1;
}
void jbd2_journal_clear_revoke(journal_t *j) { UNREFERENCED_PARAMETER(j); }

static BOOLEAN HomeBlock(PVOID ctx, ULONGLONG block)
{
    IMAGE_IO *io = ctx;
    return block < io->blocks && !io->isJournal[block];
}
static NTSTATUS WriteBlock(PVOID ctx, BOOLEAN log, ULONGLONG n, const UCHAR *data)
{
    IMAGE_IO *io = ctx;
    if (log ? n >= io->logLength : !HomeBlock(ctx, n)) return STATUS_INVALID_PARAMETER;
    RtlCopyMemory(io->image + (log ? io->map[n] : n) * io->bytes, data, io->bytes);
    return STATUS_SUCCESS;
}
static NTSTATUS Barrier(PVOID ctx)
{
    IMAGE_IO *io = ctx;
    io->barriers++;
    if (io->snapshot && io->captureAfter == -1 && io->barriers == 2)
        RtlCopyMemory(io->snapshot, io->image, (SIZE_T)io->blocks * io->bytes);
    return STATUS_SUCCESS;
}

static int ReadRecoveryLog(PVOID context, unsigned int offset, struct buffer_head **out)
{
    IMAGE_IO *io = context;
    struct buffer_head *bh;
    *out = NULL;
    if (offset >= io->logLength) return -EIO;
    io->lastLog = offset;
    io->reads++;
    bh = HeapAlloc(GetProcessHeap(), 8, sizeof(*bh) + io->bytes);
    if (!bh) return -ENOMEM;
    bh->b_data = (char *)(bh + 1);
    bh->b_size = io->bytes;
    RtlCopyMemory(bh->b_data, io->image + io->map[offset] * io->bytes, io->bytes);
    *out = bh;
    return 0;
}
static VOID ReleaseRecoveryLog(PVOID context, struct buffer_head *bh)
{
    UNREFERENCED_PARAMETER(context);
    __brelse(bh);
}
static int WriteRecoveryHome(PVOID context, ULONGLONG block, const VOID *data)
{
    IMAGE_IO *io = context;
    if (!HomeBlock(context, block)) return -EIO;
    RtlCopyMemory(io->image + block * io->bytes, data, io->bytes);
    io->writes++;
    if (io->snapshot && io->captureAfter > 0 && (ULONG)io->captureAfter == io->writes)
        RtlCopyMemory(io->snapshot, io->image, (SIZE_T)io->blocks * io->bytes);
    return 0;
}
static int FlushRecovery(PVOID context)
{
    UNREFERENCED_PARAMETER(context);
    return 0;
}

int TestReplayLinuxJournal(UCHAR *image, ULONG size, ULONG bytes, const ULONGLONG *map, ULONG n, ULONG *stats,
                           LONG captureAfter, UCHAR *snapshot)
{
    IMAGE_IO io = {0};
    journal_t j = {0};
    struct ext4_recovery_io recovery = {0};
    EXT4_TX_IO tx = {0};
    EXT2_MOUNT_GEOMETRY geometry;
    EXT2_SUPER_BLOCK checked;
    journal_superblock_t *log;
    UCHAR *scratch;
    ULONG i;
    int err = -EINVAL;
    if (!image || !map || !stats || (bytes != 1024 && bytes != 2048 && bytes != 4096) ||
        size != 64 * 1024 * 1024 || !n || n > size / bytes)
        return err;
    io.image = image; io.blocks = size / bytes; io.bytes = bytes; io.map = map; io.logLength = n;
    io.captureAfter = captureAfter; io.snapshot = snapshot;
    io.isJournal = HeapAlloc(GetProcessHeap(), 8, io.blocks * (2 + sizeof(tid_t)));
    if (!io.isJournal) return -ENOMEM;
    io.revoked = io.isJournal + io.blocks;
    io.revokeSequence = (tid_t *)(io.revoked + io.blocks);
    for (i = 0; i < n; ++i) {
        if (map[i] >= io.blocks || io.isJournal[map[i]]) goto done;
        io.isJournal[map[i]] = TRUE;
    }
    log = (journal_superblock_t *)(image + map[0] * bytes);
    if (be32_to_cpu(log->s_header.h_magic) != JBD2_MAGIC_NUMBER ||
        be32_to_cpu(log->s_header.h_blocktype) != JBD2_SUPERBLOCK_V2 ||
        be32_to_cpu(log->s_blocksize) != bytes || be32_to_cpu(log->s_maxlen) != n ||
        !be32_to_cpu(log->s_first) || be32_to_cpu(log->s_first) >= n ||
        (log->s_start && be32_to_cpu(log->s_start) < be32_to_cpu(log->s_first)) || be32_to_cpu(log->s_start) >= n)
        goto done;
    j.j_superblock = log; j.j_private = &io; j.j_dev = &io.logDevice; j.j_fs_dev = &io.homeDevice;
    io.logDevice.bd_priv = io.homeDevice.bd_priv = &io;
    j.j_format_version = 2; j.j_blocksize = bytes; j.j_maxlen = j.j_last = n;
    j.j_first = be32_to_cpu(log->s_first);
    j.j_csum_seed = crc32c(~0u, log->s_uuid, 16);
    recovery.context = &io; recovery.read_log = ReadRecoveryLog;
    recovery.release = ReleaseRecoveryLog; recovery.write_home = WriteRecoveryHome;
    recovery.flush = FlushRecovery; j.j_recovery_io = &recovery;
    err = jbd2_journal_recover(&j);
    if (j.j_failed_commit && !err) err = -EIO;
    stats[0] = io.writes; stats[1] = io.revokeHits;
    stats[2] = io.reads; stats[3] = j.j_transaction_sequence;
    stats[4] = io.lastLog; stats[5] = (ULONG)journal_tag_bytes(&j);
    if (err) goto done;
    RtlCopyMemory(&checked, image + SUPER_BLOCK_OFFSET, sizeof(checked));
    if (!NT_SUCCESS(Ext4SetRecoveryFlag(&checked, FALSE)) ||
        !NT_SUCCESS(Ext2CheckMount(&checked, 512, size, &geometry))) { err = -EIO; goto done; }
    if (geometry.ReadOnly) goto done; /* The image copy is only a projection in this case. */
    scratch = HeapAlloc(GetProcessHeap(), 0, bytes);
    if (!scratch) { err = -ENOMEM; goto done; }
    tx.Context = &io; tx.BlockBytes = bytes; tx.FsBlocks = size / bytes; tx.JournalBlocks = n;
    tx.Write = WriteBlock; tx.FlushDevice = Barrier; tx.IsHomeBlock = HomeBlock;
    if ((log->s_start && !NT_SUCCESS(Ext4CheckpointRecoveredJournal(&tx, (UCHAR *)log, j.j_transaction_sequence, scratch, bytes))) ||
        !NT_SUCCESS(Ext4FinishOrderedVolume(&tx, image + (SUPER_BLOCK_OFFSET / bytes) * bytes, (UCHAR *)log, scratch, bytes))) {
        err = -EIO;
    } else { stats[6] = 1; }
    HeapFree(GetProcessHeap(), 0, scratch);
done:
    HeapFree(GetProcessHeap(), 0, io.isJournal);
    return err;
}
