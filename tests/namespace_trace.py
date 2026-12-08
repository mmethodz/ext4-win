"""Exercise a short native namespace lifecycle and verify each recorded block cut on Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import tempfile

PAYLOAD = b'written through a native Windows file handle\n'
DIRECTORY = 'namespace-trace'
ORIGINAL = 'created.txt'
RENAMED = 'renamed.txt'


def write(root):
    if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n':
        raise ValueError('Expected the generated fixture')
    directory = root / DIRECTORY
    directory.mkdir()
    print('NAMESPACE_ACK 1 mkdir', flush=True)
    with (directory / ORIGINAL).open('xb', buffering=0) as stream:
        print('NAMESPACE_ACK 2 create', flush=True)
        if stream.write(PAYLOAD) != len(PAYLOAD):
            raise ValueError('Short native file write')
        os.fsync(stream.fileno())
        print('NAMESPACE_ACK 3 write', flush=True)
    (directory / ORIGINAL).rename(directory / RENAMED)
    print('NAMESPACE_ACK 4 rename', flush=True)
    if (directory / RENAMED).read_bytes() != PAYLOAD:
        raise ValueError('Rename changed the acknowledged bytes')
    (directory / RENAMED).unlink()
    print('NAMESPACE_ACK 5 unlink', flush=True)
    directory.rmdir()
    print('NAMESPACE_ACK 6 rmdir', flush=True)
    if directory.exists():
        raise ValueError('Removed directory remains visible')


def verify_image(work, image, commits, root_links):
    from check_write_trace import run
    raw, mount = work / 'disk.raw', work / 'mnt'
    raw.write_bytes(image)
    recovery = struct.unpack_from('<I', image, 1024 + 96)[0] & 4
    if not recovery:
        run(['e2fsck', '-fn', raw])
    run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', raw, mount])
    try:
        directory = mount / DIRECTORY
        present = 1 <= commits < 6
        if directory.exists() != present:
            raise ValueError('Incorrect directory visibility')
        if mount.stat().st_nlink != root_links + int(present):
            raise ValueError('Incorrect root link count')
        if present:
            info = directory.stat()
            if (info.st_uid, info.st_gid, info.st_nlink, stat.S_IMODE(info.st_mode)) != (0, 0, 2, 0o755):
                raise ValueError('Incorrect directory inode fields')
            expected = ORIGINAL if commits in (2, 3) else RENAMED if commits == 4 else None
            if sorted(p.name for p in directory.iterdir()) != ([expected] if expected else []):
                raise ValueError('Unexpected directory entry')
            if expected:
                file = directory / expected
                if file.read_bytes() != (PAYLOAD if commits >= 3 else b''):
                    raise ValueError('Incorrect committed file bytes')
                info = file.stat()
                if (info.st_uid, info.st_gid, info.st_nlink, stat.S_IMODE(info.st_mode)) != (0, 0, 1, 0o644):
                    raise ValueError('Incorrect regular inode fields')
        owner = mount / 'private/owner.txt'
        if owner.read_bytes() != b'owner\n':
            raise ValueError('Unrelated owner file changed')
        info = owner.stat()
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (1000, 1000, 0o600):
            raise ValueError('Unrelated permissions changed')
        if not os.path.samefile(mount / 'payload.bin', mount / 'alias.bin'):
            raise ValueError('Unrelated hard link changed')
        with (mount / 'linux-after-cut').open('xb') as stream:
            stream.write(b'Linux wrote after native namespace recovery\n')
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        run(['umount', mount])
    run(['e2fsck', '-fn', raw])


def verify(directory):
    from check_write_trace import read_log, partition, LENGTH
    layout = json.loads((directory / 'layout.json').read_text())
    original = partition(directory / 'before.vhd')
    bs, journal = layout['bytes'], set(layout['journal'])
    if bs != 4096:
        raise ValueError('The namespace trace oracle requires complete 4 KiB transfers')
    table = struct.unpack_from('<I', original, bs + 8)[0] | (struct.unpack_from('<I', original, bs + 40)[0] << 32)
    inode_bytes = struct.unpack_from('<H', original, 1024 + 88)[0]
    root_links = struct.unpack_from('<H', original, table * bs + inode_bytes + 26)[0]
    image = bytearray(original)
    commits, active = 0, None
    sequence = struct.unpack_from('>I', original, layout['journal'][0] * bs + 24)[0]
    cases = []
    events = list(read_log(directory / 'block-writes.bin'))
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        (work / 'mnt').mkdir()

        def check(event, phase):
            row = dict(event=event, phase=phase, committed=commits)
            try:
                verify_image(work, image, commits, root_links)
                row['result'] = 'pass'
            except Exception as error:
                row.update(result='fail', detail=str(error))
                print(f'Cut {event}, {phase}, commit {commits} failed: {error}', flush=True)
            cases.append(row)

        check(-1, 'initial')
        for index, (offset, payload, flags) in enumerate(events):
            if not payload:
                continue
            if offset < 0 or offset + len(payload) > LENGTH or offset % bs or len(payload) != bs:
                raise ValueError('Unexpected transfer geometry in native namespace trace')
            home = offset // bs
            magic, kind, tid = struct.unpack_from('>III', payload)
            phase = 'home'
            if home == layout['journal'][0]:
                seq, start = struct.unpack_from('>II', payload, 24)
                active = seq if start else None
                phase = 'journal start' if start else 'journal retirement'
            elif home in journal and magic == 0xc03b3998 and kind == 2:
                if active != tid or tid != (sequence + commits) % 2**32:
                    raise ValueError('Unexpected native transaction order')
                commits += 1
                phase = 'commit'
            elif home in journal:
                phase = 'descriptor' if magic == 0xc03b3998 and kind == 1 else 'journal payload'
            image[offset:offset + bs] = payload
            check(index, phase)
    if commits != len(layout['operations']) or commits != 6:
        raise ValueError(f'Expected one native transaction per acknowledged operation, saw {commits}')
    if image != partition(directory / 'fixture.vhd'):
        raise ValueError('Recorded writes do not reproduce the final guest partition')
    result = dict(driver_sha256=layout['driver_sha256'], atomic_bytes=bs,
        trace_sha256=hashlib.sha256((directory / 'block-writes.bin').read_bytes()).hexdigest(),
        transactions=commits, operations=layout['operations'], events=len(events),
        flushes=sum(not data for _, data, _ in events), cases=cases)
    (directory / 'linux-namespace-cuts.json').write_text(json.dumps(result, indent=2))
    failures = sum(row['result'] != 'pass' for row in cases)
    print(f'{len(cases)} namespace cuts, {commits} native transactions, {failures} failures')
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('write', 'verify'))
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.step == 'write':
        write(args.path)
    else:
        if os.name == 'nt' or os.geteuid() != 0:
            parser.error('Verify on Linux with private loop-mount access')
        raise SystemExit(bool(verify(args.path)))
