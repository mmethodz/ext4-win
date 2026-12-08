"""Exercise 512-byte tears of actual writes on a natively formatted 512n filesystem."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile

from check_write_trace import JBD2, LENGTH, check_image, partition, read_log
from native_rw import GROWTH


def matrix(directory):
    layout = json.loads((directory / 'layout.json').read_text())
    bs = layout['bytes']
    if bs != 4096:
        raise ValueError('Expected native formatter 4 KiB blocks')
    original = partition(directory / 'before.vhd')
    if struct.unpack_from('<III', original, 1024 + 92) != (4, 0xc2, 0x43):
        raise ValueError('Expected the native formatter checksum-free 512n profile')
    journal, jsb = set(layout['journal']), layout['journal'][0]
    features, = struct.unpack_from('>I', original, jsb * bs + 40)
    # Stock ext4 disables v3 when filesystem metadata_csum is absent. The native
    # formatter deliberately follows that same 512n profile.
    if features != 0x3:
        raise ValueError('Expected native formatter revoke and 64bit classic journal')
    next_sequence, start = struct.unpack_from('>II', original, jsb * bs + 24)
    if start:
        raise ValueError('Expected an initially clean journal')
    fs = bytearray(original)
    raw_events = list(read_log(directory / 'block-writes.bin'))
    # The preserving adapter issues each filesystem block as eight actual
    # 512-byte writes. Coalesce only validated adjacent sectors for the logical
    # transaction oracle; every sector boundary remains an explicit cut below.
    events = []
    cursor = 0
    while cursor < len(raw_events):
        offset, data, flags = raw_events[cursor]
        if not data:
            events.append((offset, data, flags, cursor))
            cursor += 1
            continue
        if offset % bs or cursor + 8 > len(raw_events):
            raise ValueError('The adapter did not start a complete filesystem-block transfer')
        pieces = raw_events[cursor:cursor + 8]
        if any(at != offset + part * 512 or len(piece) != 512 or io_flags != flags
               for part, (at, piece, io_flags) in enumerate(pieces)):
            raise ValueError('Unexpected physical sector ordering within the adapter')
        events.append((offset, b''.join(piece for _, piece, _ in pieces), flags, cursor))
        cursor += 8
    commits = length = 0
    active = None
    pending = False
    sizes = {3: 0}
    rows = []
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        (work / 'mnt').mkdir()

        def verify(event, stage, cut, count):
            row = dict(event=event, stage=stage, cut=cut, committed=count)
            try:
                check_image(work, fs, count, sizes)
                row['result'] = 'pass'
            except ValueError as error:
                row.update(result='fail', detail=str(error))
                print(f'Failed {event} {stage} {cut}: {error}', flush=True)
            rows.append(row)

        verify(-1, 'initial', 'whole', 0)
        for offset, data, flags, event in events:
            if not data:
                continue
            if len(data) != bs or offset < 0 or offset % bs or offset + bs > LENGTH:
                raise ValueError('Unexpected physical transfer bounds')
            home, previous = offset // bs, commits
            magic, kind, tid = struct.unpack_from('>III', data)
            if home == jsb:
                sequence, start = struct.unpack_from('>II', data, 24)
                if sequence != next_sequence:
                    raise ValueError('Unexpected journal sequence')
                active, pending = (sequence if start else None), bool(start)
                stage = 'journal start' if start else 'journal retirement'
            elif home in journal and magic == JBD2 and kind == 2:
                if active is None or not pending or tid != active or tid != next_sequence:
                    raise ValueError('Unexpected committed transaction')
                commits += 1
                next_sequence = (tid + 1) & 0xffffffff
                pending = False
                sizes[commits] = length
                stage = 'commit'
            elif home in journal:
                stage = 'descriptor' if magic == JBD2 and kind == 1 else 'journal payload'
            elif active is not None and pending:
                stage = 'ordered data'
                if commits + 1 >= 4:
                    chunk = GROWTH[length:length + bs]
                    if not chunk or data[:len(chunk)] != chunk:
                        raise ValueError('Actual ordered data differs from application bytes')
                    length += len(chunk)
            else:
                stage = 'home checkpoint' if active is not None else 'filesystem superblock'
            old = bytes(fs[offset:offset + bs])
            seen = {old, data}
            for boundary in range(512, bs, 512):
                for side, mixed in [('prefix', data[:boundary] + old[boundary:]),
                                    ('suffix', old[:boundary] + data[boundary:])]:
                    if mixed in seen:
                        continue
                    seen.add(mixed)
                    fs[offset:offset + bs] = mixed
                    # The complete classic commit header lies wholly in the
                    # first atomic sector; earlier payload writes were flushed.
                    count = previous if stage == 'commit' and mixed[:512] != data[:512] else commits
                    verify(event, stage, f'{side}@{boundary}', count)
            fs[offset:offset + bs] = data
            verify(event, stage, 'whole', commits)
    if fs != partition(directory / 'fixture.vhd') or length != len(GROWTH) or commits < 4:
        raise ValueError('Trace final state or workload is incomplete')
    result = dict(driver_sha256=layout['driver_sha256'], atomic_bytes=512,
                  journal_incompat=hex(features), physical_events=len(raw_events),
                  physical_writes=sum(bool(data) for _, data, _ in raw_events),
                  logical_writes=sum(bool(data) for _, data, _, _ in events),
                  flushes=sum(not data for _, data, _ in raw_events),
                  trace_sha256=hashlib.sha256((directory / 'block-writes.bin').read_bytes()).hexdigest(),
                  final_partition_sha256=hashlib.sha256(fs).hexdigest(), cases=rows,
                  limits='Prefix and suffix tears at each 512-byte sector boundary, in issue order; no volatile-cache reordering.')
    (directory / 'linux-native-format-sector-cuts.json').write_text(json.dumps(result, indent=2))
    failures = sum(row['result'] != 'pass' for row in rows)
    print(f'{len(rows)} native-format 512n Linux mount/content/write/e2fsck checks; {failures} failures')
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Run in an isolated Linux mount namespace as root')
    raise SystemExit(bool(matrix(args.directory)))
