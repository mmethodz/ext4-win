"""Independent e2fsprogs check of generated Windows symlink test output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from native_symlinks import APPEND

ROOT = Path(__file__).resolve().parents[1]
BLOCK_BYTES = 4096
PARTITION_OFFSET = 1024**2
PARTITION_BYTES = 64 * 1024**2
VHD_BYTES = 69632512


def inode(raw, number):
    sb = raw[1024:2048]
    size = struct.unpack_from('<H', sb, 88)[0]
    per_group = struct.unpack_from('<I', sb, 40)[0]
    group, index = divmod(number - 1, per_group)
    descriptor_size = struct.unpack_from('<H', sb, 254)[0]
    descriptor = BLOCK_BYTES + group * descriptor_size
    table = struct.unpack_from('<I', raw, descriptor + 8)[0]
    if descriptor_size >= 64:
        table |= struct.unpack_from('<I', raw, descriptor + 40)[0] << 32
    offset = table * BLOCK_BYTES + index * size
    return raw[offset:offset + size]


def symlink_payload(partition, node):
    """Read the fixture's inline or initialized depth-zero extent payload."""
    size = struct.unpack_from('<I', node, 4)[0]
    flags = struct.unpack_from('<I', node, 32)[0]
    if not flags & 0x80000:
        if size > 60:
            raise ValueError('Unsupported non-extent slow symlink in fixture')
        return node[40:40 + size], False

    magic, entries, maximum, depth = struct.unpack_from('<HHHH', node, 40)
    if magic != 0xf30a or depth or maximum != 4 or not 1 <= entries <= maximum:
        raise ValueError('Unsupported slow-symlink extent tree in fixture')
    payload = bytearray()
    for index in range(entries):
        logical, blocks, high, low = struct.unpack_from('<IHHI', node, 52 + index * 12)
        if not blocks or blocks > 32768 or logical * BLOCK_BYTES != len(payload):
            raise ValueError('Slow-symlink extent is unwritten, empty or noncontiguous')
        home = (high << 32) | low
        start = home * BLOCK_BYTES
        end = start + blocks * BLOCK_BYTES
        if not home or end > len(partition):
            raise ValueError('Slow-symlink extent leaves the fixture partition')
        payload.extend(partition[start:end])
    if len(payload) < size:
        raise ValueError('Slow-symlink payload is shorter than its inode size')
    return bytes(payload[:size]), True


def verify_link_payload(before, after, node, expected, name):
    source_payload, allocated = symlink_payload(before, node)
    result_payload, _ = symlink_payload(after, node)
    if source_payload != expected.encode('utf-8'):
        raise ValueError('Source symlink payload differs from the manifest: ' + name)
    if result_payload != source_payload:
        raise ValueError('Symlink payload bytes changed: ' + name)
    return allocated, len(source_payload)


def verify(current, source, written):
    for path in (current, source):
        if ROOT / 'build' not in path.resolve().parents or path.stat().st_size != VHD_BYTES:
            raise ValueError('Expected generated fixed VHD under build')
    model = json.loads(source.with_suffix('.json').read_text())
    original = source.read_bytes()
    result = current.read_bytes()
    partition_end = PARTITION_OFFSET + PARTITION_BYTES
    before = original[PARTITION_OFFSET:partition_end]
    after = result[PARTITION_OFFSET:partition_end]
    if original[:PARTITION_OFFSET] != result[:PARTITION_OFFSET] or original[partition_end:] != result[partition_end:]:
        raise ValueError('Windows changed GPT, neighboring bytes or VHD footer')
    allocated_count = allocated_bytes = declared_file_bytes = 0
    with tempfile.TemporaryDirectory(prefix='symlink-oracle-', dir=current.parent) as temp:
        image = Path(temp) / 'partition.raw'
        image.write_bytes(after)
        check = subprocess.run(['e2fsck', '-fn', image], capture_output=True, text=True, timeout=60)
        print(check.stdout, check.stderr)
        if check.returncode or any(marker in check.stdout + check.stderr for marker in ('Fix?', 'WARNING')):
            raise ValueError('Strict fsck failed')

        def debug(command):
            return subprocess.check_output(['debugfs', '-R', command, image],
                stderr=subprocess.DEVNULL, timeout=30)

        for path, expected in model['files'].items():
            value = expected.encode() + (APPEND if written and path == 'private/owner.txt' else b'')
            if debug('cat /' + path) != value:
                raise ValueError('File bytes changed unexpectedly: ' + path)
            declared_file_bytes += len(value)
        for name, row in model['links'].items():
            text = debug('stat /' + name).decode()
            number = int(re.search(r'Inode:\s*(\d+)', text)[1])
            source_node = inode(before, number)
            if number != row['inode'] or source_node != inode(after, number):
                raise ValueError('Symlink inode/namespace was changed: ' + name)
            allocated, length = verify_link_payload(before, after, source_node, row['target'], name)
            if allocated:
                allocated_count += 1
                allocated_bytes += length
        if not written and result != original:
            raise ValueError('Read-only test was not byte-identical')
        owner = debug('stat /private/owner.txt').decode()
        if not re.search(r'User:\s*1000\s+Group:\s*1000', owner) or not re.search(r'Mode:\s*0600', owner):
            raise ValueError('Canonical target ownership/mode changed')
    report = dict(result='pass', written=written, strict_fsck=True,
        declared_file_count_verified=len(model['files']), declared_file_bytes_verified=declared_file_bytes,
        declared_symlink_inode_count=len(model['links']), declared_symlink_inodes_unchanged=True,
        declared_symlink_payloads_match_source_and_manifest=True,
        allocated_symlink_payload_count_verified=allocated_count,
        allocated_symlink_payload_bytes_verified=allocated_bytes,
        outside_partition_unchanged=True, readonly_bytes_identical=(result == original),
        partition_sha256=hashlib.sha256(after).hexdigest())
    (current.parent / 'linux-oracle.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('current', type=Path)
    parser.add_argument('source', type=Path)
    parser.add_argument('--written', action='store_true')
    args = parser.parse_args()
    if os.name == 'nt':
        parser.error('Use stock Linux e2fsprogs')
    verify(args.current.resolve(), args.source.resolve(), args.written)
