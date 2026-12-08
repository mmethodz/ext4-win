"""Check real 2 KiB ext4 writes carried by 4 KiB physical-sector transfers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile

from check_write_trace import JBD2, LENGTH, PARTITION, check_image, partition, read_log
from native_rw import GROWTH


def crc32c(data, crc=0xffffffff):
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc


def matrix(directory):
    layout = json.loads((directory / 'layout.json').read_text())
    bs, atomic = layout['bytes'], 4096
    if bs != 2048 or PARTITION % atomic:
        raise ValueError('Expected the aligned 2 KiB ext4 fixture')
    original = partition(directory / 'before.vhd')
    compat, incompat = struct.unpack_from('<II', original, 1024 + 92)
    if not compat & 0x1000 or not incompat & 0x2000:
        raise ValueError('Expected both orphan_file and metadata_csum_seed')
    journal, jsb = set(layout['journal']), layout['journal'][0]
    flags = struct.unpack_from('>I', original, jsb * bs + 40)[0]
    checksummed = bool(flags & (8 | 16))
    if flags & (8 | 16) == (8 | 16) or flags & ~(1 | 2 | 8 | 16):
        raise ValueError('Unsupported JBD2 journal checksum combination')
    seed = crc32c(original[jsb * bs + 48:jsb * bs + 64])
    fs = bytearray(original)
    events = list(read_log(directory / 'block-writes.bin'))
    sizes = {3: 0}
    active = commits = length = 0
    rows = []
    preserving = writes = 0
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / 'mnt').mkdir()

        def verify(event, label):
            row = dict(event=event, stage=label, committed=commits)
            try:
                check_image(work, fs, commits, sizes)
                row['result'] = 'pass'
            except ValueError as error:
                row.update(result='fail', detail=str(error))
                print(f'Failed event {event} {label}: {error}', flush=True)
            rows.append(row)

        verify(-1, 'initial')
        for event, (offset, payload, io_flags) in enumerate(events):
            if not payload:
                continue
            if len(payload) != atomic or offset < 0 or offset % atomic or offset + atomic > LENGTH:
                raise ValueError(f'Event {event} is not one aligned physical-sector transfer')
            previous = bytes(fs[offset:offset + atomic])
            changed = [part for part in range(0, atomic, bs)
                       if previous[part:part + bs] != payload[part:part + bs]]
            if len(changed) > 1:
                raise ValueError(f'Event {event} changed both filesystem blocks in one RMW')
            writes += 1
            preserving += bool(changed)
            label = 'unchanged preserving write'
            for part in changed:
                data = payload[part:part + bs]
                home = (offset + part) // bs
                magic, kind, tid = struct.unpack_from('>III', data)
                if home == jsb:
                    sequence, start = struct.unpack_from('>II', data, 24)
                    active = sequence if start else 0
                    label = 'journal start' if start else 'journal retirement'
                elif home in journal and magic == JBD2 and kind == 2:
                    if checksummed:
                        block = bytearray(data)
                        provided = struct.unpack_from('>I', block, 16)[0]
                        block[16:20] = bytes(4)
                        if provided != crc32c(block, seed):
                            raise ValueError('The actual Windows writer emitted an invalid commit checksum')
                    if not active or tid != active or tid != commits + 1:
                        raise ValueError('Unexpected committed transaction sequence')
                    commits = tid
                    sizes[commits] = length
                    label = 'checksummed commit' if checksummed else 'atomic whole commit'
                elif home in journal:
                    label = 'journal descriptor or payload'
                elif active > commits:
                    label = 'ordered data'
                    if active >= 4:
                        chunk = GROWTH[length:length + bs]
                        if not chunk or data[:len(chunk)] != chunk:
                            raise ValueError('Ordered data differs from the application growth bytes')
                        length += len(chunk)
                elif active:
                    label = 'home checkpoint'
                else:
                    label = 'filesystem superblock'
            fs[offset:offset + atomic] = payload
            verify(event, label)
        if fs != partition(directory / 'fixture.vhd'):
            raise ValueError('Reapplying the physical trace does not reproduce the guest output')
        if length != len(GROWTH) or commits < 4 or not preserving:
            raise ValueError('The trace lacks the complete allocation workload')
    result = dict(driver_sha256=layout['driver_sha256'], filesystem_block_bytes=bs,
                  physical_atomic_bytes=atomic, events=len(events), physical_writes=writes,
                  journal_checksums=checksummed,
                  preserving_rmw_writes=preserving,
                  trace_sha256=hashlib.sha256((directory / 'block-writes.bin').read_bytes()).hexdigest(),
                  final_partition_sha256=hashlib.sha256(fs).hexdigest(),
                  cases=rows,
                  limits='Whole 4 KiB transfer cuts in issue order. Volatile-cache reordering is a separate model.')
    report = directory / 'linux-subsector-cut-matrix.json'
    report.write_text(json.dumps(result, indent=2))
    failures = sum(row['result'] == 'fail' for row in rows)
    print(f'{len(rows)} stock Linux mount, content, write and e2fsck checks; {failures} failures; '
          f'{preserving} preserving 4 KiB RMW transfers')
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Run in the disposable Linux environment with loop-mount access')
    raise SystemExit(bool(matrix(args.directory)))
