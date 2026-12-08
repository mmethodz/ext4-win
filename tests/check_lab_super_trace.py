"""Check physical 512n lab-super writes; no guest, mount or recovery simulation.

This verifies the recorded issue-order transfers and superblock invariant only.
It does not certify every possible JBD2 tear, reordering or power-loss outcome.
The caller owns image cleanup after its final dependent checker returns.
"""
import argparse
from collections import Counter
import hashlib
from itertools import chain
import json
from pathlib import Path
import struct
import uuid

from check_write_trace import JBD2, PARTITION, partition, read_log

SUPER = 1024
SECTOR = 512
LABEL = b'EXT4LAB512N_TEST'


def _crc_table():
    rows = []
    for value in range(256):
        for _ in range(8):
            value = (value >> 1) ^ (0x82f63b78 if value & 1 else 0)
        rows.append(value)
    return tuple(rows)


CRC_TABLE = _crc_table()


def crc32c(data):
    value = 0xffffffff
    for byte in data:
        value = (value >> 8) ^ CRC_TABLE[(value ^ byte) & 255]
    return value


def _super(image):
    return bytes(image[SUPER:SUPER + 1024])


def _free(superblock):
    blocks, inodes = struct.unpack_from('<II', superblock, 12)
    blocks |= struct.unpack_from('<I', superblock, 344)[0] << 32
    return blocks, inodes


def _valid_super(current, baseline):
    if len(current) != 1024 or crc32c(current[:1020]) != struct.unpack_from('<I', current, 1020)[0]:
        raise ValueError('Primary superblock CRC32C is invalid at an intermediate physical write')
    if current[512:] != baseline[512:]:
        raise ValueError('The frozen second superblock sector changed')
    if current[104:136] != baseline[104:136] or current[24:28] != baseline[24:28]:
        raise ValueError('Filesystem identity or block geometry changed')
    if any(current[start:end] != baseline[start:end] for start, end in
           ((4, 8), (56, 60), (92, 96), (100, 104), (336, 344), (373, 374))):
        raise ValueError('Filesystem geometry, format or checksum type changed')
    if (struct.unpack_from('<I', current, 96)[0] ^ struct.unpack_from('<I', baseline, 96)[0]) & ~4:
        raise ValueError('A non-recovery incompatibility feature changed')


def check_events(original, expected, layout, events, *, minimum_allocations=2):
    """Replay byte ranges, including writes spanning multiple filesystem blocks."""
    baseline = _super(original)
    if len(baseline) != 1024 or len(expected) != len(original):
        raise ValueError('Incomplete before/after partition')
    if struct.unpack_from('<H', baseline, 56)[0] != 0xef53 or not struct.unpack_from('<I', baseline, 100)[0] & 0x400:
        raise ValueError('Expected checksummed ext4')
    if baseline[120:136] != LABEL or baseline[373] != 1:
        raise ValueError('Expected the explicitly labeled CRC32C lab filesystem')
    bs = 1024 << struct.unpack_from('<I', baseline, 24)[0]
    blocks = struct.unpack_from('<I', baseline, 4)[0] | (struct.unpack_from('<I', baseline, 336)[0] << 32)
    if (bs not in (1024, 2048, 4096) or layout.get('bytes') != bs or blocks * bs != len(original) or
        layout.get('logical_sector_bytes') != SECTOR or layout.get('physical_sector_bytes') != SECTOR or
        layout.get('partition_offset_bytes') != PARTITION or layout.get('partition_bytes') != len(original)):
        raise ValueError('Trace layout does not attest aligned 512n/block geometry')
    journal = layout.get('journal', [])
    if (len(journal) < 2 or len(set(journal)) != len(journal) or
        any(type(block) is not int or block < 0 or block >= blocks for block in journal)):
        raise ValueError('Invalid journal block map')
    jsb = bytes(original[journal[0] * bs:(journal[0] + 1) * bs])
    if struct.unpack_from('>II', jsb) != (JBD2, 4) or struct.unpack_from('>I', jsb, 12)[0] != bs:
        raise ValueError('Journal mapping/block geometry is inconsistent')
    if struct.unpack_from('>I', jsb, 16)[0] != len(journal) or struct.unpack_from('>I', jsb, 28)[0]:
        raise ValueError('Expected the complete, initially clean internal journal')
    first = struct.unpack_from('>I', jsb, 20)[0]
    if not 0 < first < len(journal) or struct.unpack_from('>I', jsb, 32)[0] or struct.unpack_from('>I', jsb, 64)[0] != 1:
        raise ValueError('Expected a valid single-user internal journal')
    initial_sequence = struct.unpack_from('>I', jsb, 24)[0]
    compatible, features, readonly = struct.unpack_from('>III', jsb, 36)
    checksums = features & (8 | 16)
    # ext4 metadata_csum is independent of JBD2 checksums. The native writer
    # supports classic journals as well as v2/v3 CRC32C, but not compat-checksum
    # v1, async commits, fast commits, or unknown feature combinations.
    if compatible or readonly or checksums == (8 | 16) or features & ~(1 | 2 | 8 | 16):
        raise ValueError('Unsupported JBD2 feature combination')
    checksum_mode = 'v3-crc32c' if checksums & 16 else 'v2-crc32c' if checksums & 8 else 'none'
    if checksums:
        checksum_super = bytearray(jsb[:1024])
        provided = struct.unpack_from('>I', checksum_super, 252)[0]
        checksum_super[252:256] = bytes(4)
        if jsb[80] != 4 or crc32c(checksum_super) != provided:
            raise ValueError('Unsupported or invalid JBD2 superblock CRC32C')
    seed = jsb[48:64]
    _valid_super(baseline, baseline)
    if struct.unpack_from('<I', baseline, 96)[0] & 4:
        raise ValueError('The trace must start with a clean filesystem')
    fs = bytearray(original)
    journal_set = set(journal)
    commits, allocation_commits = set(), set()
    last_commit = None
    writes = flushes = fua = super_writes = allocations = event_count = 0
    clean_dirty = dirty_clean = 0
    write_lengths = Counter()
    super_events = []
    for event_count, (offset, payload, flags) in enumerate(events, 1):
        if not payload:
            if flags != 1:
                raise ValueError('A non-flush event has no payload')
            flushes += 1
            continue
        end = offset + len(payload)
        if flags not in (0, 2) or offset < 0 or end > len(fs) or offset % SECTOR or len(payload) % SECTOR:
            raise ValueError(f'Event {event_count}: unaligned or out-of-partition transfer')
        # Check physical overlap, not just changed bytes or starting offsets.
        # Even an identical rewrite of sector two violates the safety claim.
        if offset < SUPER + 1024 and end > SUPER + SECTOR:
            raise ValueError(f'Event {event_count}: physical transfer touches the forbidden second superblock sector')
        touches_super = offset < SUPER + SECTOR and end > SUPER
        if touches_super and (offset != SUPER or len(payload) != SECTOR):
            raise ValueError(f'Event {event_count}: primary superblock transfer is not exactly its first sector')
        before = _super(fs)
        fs[offset:end] = payload
        after = _super(fs)
        _valid_super(after, baseline)
        writes += 1
        write_lengths[len(payload)] += 1
        fua += bool(flags & 2)
        active_sequence, active_start = struct.unpack_from('>II', fs, journal[0] * bs + 24)
        current_jsb = fs[journal[0] * bs:(journal[0] + 1) * bs]
        if (current_jsb[:24] != jsb[:24] or current_jsb[36:84] != jsb[36:84] or
            (active_start and not first <= active_start < len(journal))):
            raise ValueError('Journal format, identity or active-log geometry changed')
        # A transfer may begin in the preceding block and overlap a commit's
        # header, or complete an earlier partial commit. Inspect all overlaps.
        for home in range(offset // bs, (end - 1) // bs + 1):
            if home not in journal_set or home == journal[0]:
                continue
            block = bytearray(fs[home * bs:(home + 1) * bs])
            magic, kind, sequence = struct.unpack_from('>III', block)
            if (magic != JBD2 or kind != 2 or not active_start or sequence != active_sequence or
                ((sequence - initial_sequence) & 0xffffffff) >= 0x80000000):
                continue
            if checksums:
                provided = struct.unpack_from('>I', block, 16)[0]
                block[16:20] = bytes(4)
                if crc32c(seed + block) != provided:
                    continue  # This is an intermediate partial journal transfer.
            elif not (offset < home * bs + SECTOR and end > home * bs):
                # Classic journals contain no commit checksum to validate. Only
                # count a matching active-sequence header actually transferred
                # in this event, never a stale header exposed by a tail write.
                continue
            if sequence not in commits:
                commits.add(sequence)
                last_commit = sequence
        if touches_super:
            was_dirty = bool(struct.unpack_from('<I', before, 96)[0] & 4)
            now_dirty = bool(struct.unpack_from('<I', after, 96)[0] & 4)
            clean_dirty += not was_dirty and now_dirty
            dirty_clean += was_dirty and not now_dirty
            old_counts, new_counts = _free(before), _free(after)
            allocated = any(new < old for old, new in zip(old_counts, new_counts))
            if allocated:
                if last_commit is None:
                    raise ValueError('Allocation counters changed without a preceding observed commit header')
                allocations += 1
                allocation_commits.add(last_commit)
            super_writes += 1
            super_events.append(dict(event=event_count, dirty=now_dirty, free_blocks=new_counts[0],
                                     free_inodes=new_counts[1], allocation=allocated, preceding_commit=last_commit))
    if bytes(fs) != bytes(expected):
        raise ValueError('Replayed physical transfers do not exactly reproduce the final guest partition')
    if (not clean_dirty or clean_dirty != dirty_clean or struct.unpack_from('<I', _super(fs), 96)[0] & 4 or
        struct.unpack_from('>I', fs, journal[0] * bs + 28)[0]):
        raise ValueError('Trace lacks complete clean-to-dirty-to-clean session transitions')
    if len(allocation_commits) < minimum_allocations:
        raise ValueError('Trace does not show multiple distinct allocation transactions')
    return dict(filesystem_uuid=str(uuid.UUID(bytes=baseline[104:120])), filesystem_block_bytes=bs,
                logical_sector_bytes=SECTOR, physical_sector_bytes=SECTOR, events=event_count,
                physical_writes=writes, flushes=flushes, fua_writes=fua, primary_super_writes=super_writes,
                physical_write_lengths=dict(sorted(write_lengths.items())),
                forbidden_second_sector_transfers=0, clean_to_dirty=clean_dirty, dirty_to_clean=dirty_clean,
                journal_feature_compat=compatible, journal_feature_incompat=features, journal_feature_ro_compat=readonly,
                journal_checksum_mode=checksum_mode,
                commit_checksum_validation='crc32c' if checksums else 'not present in this journal format',
                observed_commit_ids=sorted(commits), allocation_counter_updates=allocations,
                allocation_transaction_ids=sorted(allocation_commits), all_intermediate_primary_crcs_valid=True,
                frozen_tail_sha256=hashlib.sha256(baseline[512:]).hexdigest(),
                final_partition_sha256=hashlib.sha256(fs).hexdigest(), final_guest_equality=True,
                super_events=super_events,
                scope=('Recorded physical issue-order writes, matching active-sequence commit headers and primary-super invariant only; '
                       'classic journals have no commit checksum; no full journal replay or all JBD2 crash/reordering permutations.'))


def check_directory(directory, *, logs=('block-writes.bin',), after='fixture.vhd'):
    directory = Path(directory)
    layout = json.loads((directory / 'layout.json').read_text())
    paths = [directory / name for name in logs]
    report_path = directory / 'lab-super-trace-report.json'
    try:
        result = check_events(partition(directory / 'before.vhd'), partition(directory / after), layout,
                              chain.from_iterable(read_log(path) for path in paths))
        result.update(driver_sha256=layout.get('driver_sha256'), passed=True,
                      trace_sha256={path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths})
    except (ValueError, struct.error) as error:
        report_path.write_text(json.dumps(dict(passed=False, error=str(error), driver_sha256=layout.get('driver_sha256')), indent=2))
        raise
    report_path.write_text(json.dumps(result, indent=2))
    print(f'Physical lab trace passed: {result["primary_super_writes"]} first-sector super writes, '
          f'{len(result["allocation_transaction_ids"])} allocation transactions, '
          f'{result["clean_to_dirty"]} clean/dirty/clean cycles, exact final guest equality.')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--logs', nargs='+', default=['block-writes.bin'])
    parser.add_argument('--after', default='fixture.vhd')
    args = parser.parse_args()
    check_directory(args.directory, logs=tuple(args.logs), after=args.after)
