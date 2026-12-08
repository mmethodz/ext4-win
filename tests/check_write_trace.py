"""Reconstruct sector-loss cases from an actual mounted Windows driver's block log.

Run on Linux against the directory produced by qemu_write_trace.py. Only regular
fixture files are inputs. Each Linux mount uses a new private partition copy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import stat
import struct
import subprocess
import tempfile

from native_rw import DIRECT, GROWTH, OWNER

PARTITION = 1024 * 1024
LENGTH = 64 * PARTITION
JBD2 = 0xc03b3998


def read_log(path):
    with path.open('rb') as stream:
        magic, version, count, sector = struct.unpack('<QQQI', stream.read(28))
        if (magic, version, sector) != (0x6a736677736872, 1, 512) or not 1 <= count <= 100000:
            raise ValueError('Unexpected blklogwrites header')
        stream.seek(sector)
        for i in range(count):
            header = stream.read(sector)
            address, length, flags, extra = struct.unpack_from('<QQQQ', header)
            if flags not in (0, 1, 2) or extra or (flags == 1) != (length == 0):
                raise ValueError(f'Unsupported block log entry {i}')
            payload = stream.read(length * sector)
            if len(payload) != length * sector:
                raise ValueError('Short block log')
            yield address * sector - PARTITION, payload, flags
        if stream.read(1):
            raise ValueError('Unexpected trailing block records')


def partition(path):
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size != 69632512:
        raise ValueError('Expected a disposable fixed fixture VHD')
    with path.open('rb') as disk:
        disk.seek(PARTITION)
        return disk.read(LENGTH)


def run(command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode or ('e2fsck' in command[0] and ('Fix?' in result.stdout or 'WARNING' in result.stdout)):
        raise ValueError(result.stdout.strip()[-1200:])


def check_image(work, image, commits, sizes):
    raw, mount = work / 'disk.raw', work / 'mnt'
    raw.write_bytes(image)
    run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', raw, mount])
    try:
        owner = mount / 'private/owner.txt'
        if owner.read_bytes() != (OWNER if commits >= 1 else b'owner\n'):
            raise ValueError('Incorrect append visibility or bytes')
        info = owner.stat()
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (1000, 1000, 0o600):
            raise ValueError('Incorrect original ownership or mode')
        if commits >= 2 and (mount / 'group.txt').read_bytes() != DIRECT:
            raise ValueError('Earlier committed direct-write data changed')
        new = mount / 'windows-created.bin'
        if new.exists() != (commits >= 3):
            raise ValueError('Incorrect directory commit visibility')
        if commits >= 3:
            if new.read_bytes() != GROWTH[:sizes[commits]]:
                raise ValueError('Allocation exposed incorrect data or length')
            info = new.stat()
            if (info.st_uid, info.st_gid, info.st_nlink, stat.S_IMODE(info.st_mode)) != (0, 0, 1, 0o644):
                raise ValueError('Incorrect created inode fields')
        if not os.path.samefile(mount / 'payload.bin', mount / 'alias.bin'):
            raise ValueError('Unrelated hard link changed')
        with (mount / 'linux-after-cut').open('xb') as output:
            output.write(b'kernel replay\n')
            output.flush()
            os.fsync(output.fileno())
    finally:
        run(['umount', mount])
    run(['e2fsck', '-fn', raw])


def persistence_masks(count):
    """Choose non-prefix subsets of outstanding writes on a volatile device."""
    full = (1 << count) - 1
    if count <= 7:
        masks = range(1, full)
    else:
        bits = [1 << i for i in range(count)]
        odd = sum(bits[1::2])
        rng = random.Random(20261201 + count)
        masks = sorted(set(bits + [full ^ bit for bit in bits] +
                           [odd, full ^ odd] + [rng.getrandbits(count) for _ in range(24)]))
    # Prefix cuts (including empty and full) are already checked at each event.
    return [mask for mask in masks if mask & (mask + 1)]


def matrix(directory, atomic_bytes, reorder=False):
    layout = json.loads((directory / 'layout.json').read_text())
    bs = layout['bytes']
    journal = set(layout['journal'])
    jsb = layout['journal'][0]
    original = partition(directory / 'before.vhd')
    if bs % atomic_bytes or PARTITION % atomic_bytes:
        raise ValueError('This checker requires aligned filesystem-block writes')
    jsb_flags, = struct.unpack_from('>I', original, jsb * bs + 40)
    checksummed = bool(jsb_flags & (8 | 16))
    if checksummed and (atomic_bytes != 4096 or bs != 4096):
        raise ValueError('Checksummed journal traces require full 4 KiB atomic transfers')
    initial_sequence, initial_start = struct.unpack_from('>II', original, jsb * bs + 24)
    if initial_start:
        raise ValueError('The trace must start from a clean journal')
    journal_uuid = original[jsb * bs + 48:jsb * bs + 64]
    events = list(read_log(directory / 'block-writes.bin'))
    final = bytearray(original)
    for offset, data, flags in events:
        if data:
            if offset < 0 or offset + len(data) > LENGTH or offset % bs or len(data) != bs:
                raise ValueError('The fixture trace contains an unexpected transfer')
            final[offset:offset + bs] = data
    if final != partition(directory / 'fixture.vhd'):
        raise ValueError('Reapplying every recorded write did not reproduce the final guest partition')
    fs = bytearray(original)
    commits = length = 0
    active = None
    next_sequence = initial_sequence
    pending_commit = False
    sizes = {3: 0}
    cases = []
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / 'mnt').mkdir()

        def verify(event, label, variant, seq):
            row = dict(event=event, stage=label, cut=variant, committed=seq)
            try:
                check_image(work, fs, seq, sizes)
                row['result'] = 'pass'
            except ValueError as error:
                row.update(result='fail', detail=str(error))
                print(f'Failed {event} {label} {variant}: {error}', flush=True)
            cases.append(row)

        # Preserve the last completed flush and allow writes issued after it
        # to reach persistence out of order. An isolated commit has two states,
        # both already tested as whole cuts. Mixed commit groups are rejected.
        pending = []

        def verify_flush_group(event):
            if not reorder or len(pending) < 2:
                pending.clear()
                return
            if len(set(entry[0] for entry in pending)) != len(pending):
                raise ValueError('Repeated offset in a flush group needs a per-sector ordering oracle')
            if any(entry[3] == 'commit' for entry in pending):
                raise ValueError('Journal commit shares a barrier with other writes')
            # Only changed writes contribute distinct image states.
            changes = [entry for entry in pending if entry[1] != entry[2]]
            for mask in persistence_masks(len(changes)):
                for bit, (offset, old, new, label) in enumerate(changes):
                    fs[offset:offset + bs] = new if mask & (1 << bit) else old
                verify(event, 'outstanding writes before flush', f'subset-{mask:x}', commits)
            for offset, old, new, label in changes:
                fs[offset:offset + bs] = new
            pending.clear()

        verify(-1, 'initial', 'whole', 0)
        for event, (offset, data, flags) in enumerate(events):
            if not data:
                verify_flush_group(event)
                continue  # The same bytes already represent the completed barrier.
            if reorder and flags & 2:
                raise ValueError('This volatile-cache oracle requires writes without FUA')
            home = offset // bs
            magic, kind, tid = struct.unpack_from('>III', data)
            previous = commits
            if home == jsb:
                seq, start = struct.unpack_from('>II', data, 24)
                if seq != next_sequence:
                    raise ValueError('The journal boundary has an unexpected transaction sequence')
                active = seq if start else None
                pending_commit = bool(start)
                label = 'journal start' if start else 'journal retirement'
            elif home in journal and magic == JBD2 and kind == 2:
                if active is None or not pending_commit or tid != active or tid != next_sequence:
                    raise ValueError('Unexpected live journal transaction sequence')
                if checksummed:
                    from journal_replay import crc32c
                    block = bytearray(data)
                    provided, = struct.unpack_from('>I', block, 16)
                    block[16:20] = bytes(4)
                    if crc32c(journal_uuid + block) != provided:
                        raise ValueError('The Windows commit block has an invalid CRC32C')
                commits += 1
                next_sequence = (tid + 1) & 0xffffffff
                pending_commit = False
                sizes[commits] = length
                label = 'commit'
            elif home in journal:
                label = 'descriptor' if magic == JBD2 and kind == 1 else 'journal payload'
            elif active is not None and pending_commit:
                label = 'ordered data'
                if commits + 1 >= 4:
                    chunk = GROWTH[length:length + bs]
                    if not chunk or data[:len(chunk)] != chunk:
                        raise ValueError('Logged growth data differs from application input')
                    length += len(chunk)
            elif active is not None:
                label = 'home checkpoint'
            else:
                label = 'filesystem superblock'
            old = bytes(fs[offset:offset + bs])
            if reorder:
                pending.append((offset, old, data, label))
            # Each changed-sector boundary can leave either half of the transfer
            # persisted. Unchanged bytes and byte-identical outcomes need one test.
            seen = {old, data}
            for boundary in range(atomic_bytes, bs, atomic_bytes):
                for side, mixed in [('prefix', data[:boundary] + old[boundary:]),
                                    ('suffix', old[:boundary] + data[boundary:])]:
                    if mixed in seen:
                        continue
                    seen.add(mixed)
                    fs[offset:offset + bs] = mixed
                    # The partial-transfer model admits only unchecksummed JBD2.
                    # Its commit header lies wholly in the first logical sector.
                    seq = previous if label == 'commit' and mixed[:512] != data[:512] else commits
                    verify(event, label, f'{side}@{boundary}', seq)
            fs[offset:offset + bs] = data
            verify(event, label, 'whole', commits)
        verify_flush_group(len(events))
    if length != len(GROWTH) or commits < 4:
        raise ValueError('Incomplete workload in the trace')
    result = dict(driver_sha256=layout['driver_sha256'],
                  trace_sha256=hashlib.sha256((directory / 'block-writes.bin').read_bytes()).hexdigest(),
                  atomic_bytes=atomic_bytes, events=len(events), flushes=sum(not data for _, data, _ in events),
                  journal_incompat=hex(jsb_flags), journal_initial_sequence=initial_sequence,
                  cache_reordering=reorder,
                  final_partition_sha256=hashlib.sha256(final).hexdigest(),
                  cases=cases)
    (directory / f'linux-cut-matrix-{atomic_bytes}.json').write_text(json.dumps(result, indent=2))
    failures = sum(row['result'] == 'fail' for row in cases)
    print(f'{len(cases)} stock Linux mount, content, write and filesystem checks, {failures} failures')
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--atomic-bytes', type=int, choices=(512, 1024, 2048, 4096), default=512)
    parser.add_argument('--reorder', action='store_true',
                        help='also permute persistence of whole writes between device flushes')
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Run in the disposable Linux test environment with loop-mount access')
    args = parser.parse_args()
    raise SystemExit(bool(matrix(args.directory, args.atomic_bytes, args.reorder)))
