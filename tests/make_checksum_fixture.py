"""Enable stock Linux JBD2 checksums on a private copy of the fixed test VHD."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

PARTITION = 1024**2
LENGTH = 64 * PARTITION


def manifest(root):
    result = {}
    for path in sorted(root.rglob('*')):
        info = path.stat()
        result[str(path.relative_to(root))] = dict(uid=info.st_uid, gid=info.st_gid,
            mode=info.st_mode, links=info.st_nlink, size=info.st_size, inode=info.st_ino,
            mtime=info.st_mtime_ns, ctime=info.st_ctime_ns, atime=info.st_atime_ns,
            sha256=hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
    return result


def build(source, target):
    if source.stat().st_size != 69632512 or target.exists():
        raise ValueError('Use the fixed generated fixture and a new output path')
    original = source.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        image, root = Path(tmp) / 'partition.raw', Path(tmp) / 'mounted'
        image.write_bytes(original[PARTITION:PARTITION + LENGTH])
        root.mkdir()
        subprocess.run(['mount', '-t', 'ext4', '-o', 'loop,ro,noload,nodev,nosuid,noexec', image, root], check=True)
        try:
            before = manifest(root)
        finally:
            subprocess.run(['umount', root], check=True)
        subprocess.run(['mount', '-t', 'ext4', '-o',
            'loop,rw,noatime,journal_checksum,noinit_itable,nodev,nosuid,noexec', image, root], check=True)
        try:
            if manifest(root) != before:
                raise ValueError('The controlled Linux mount changed a fixture file or its metadata')
        finally:
            subprocess.run(['umount', root], check=True)
        subprocess.run(['e2fsck', '-fn', image], check=True)
        journal = int(subprocess.check_output(['debugfs', '-R', 'bmap <8> 0', image], stderr=subprocess.DEVNULL))
        partition = image.read_bytes()
        bs = 1024 << struct.unpack_from('<I', partition, 1024 + 24)[0]
        header = partition[journal * bs:journal * bs + 1024]
        sequence, start = struct.unpack_from('>II', header, 24)
        compat, incompat, ro = struct.unpack_from('>III', header, 36)
        if start or compat or ro or not incompat & 16 or incompat & 8:
            raise ValueError('Linux did not leave an empty checksum-v3 journal')
        result = original[:PARTITION] + partition + original[PARTITION + LENGTH:]
        with target.open('xb') as output:
            output.write(result)
    if source.read_bytes() != original:
        raise ValueError('The original fixture changed')
    report = dict(source_sha256=hashlib.sha256(original).hexdigest(),
        target_sha256=hashlib.sha256(result).hexdigest(), block_size=bs,
        journal_sequence=sequence, journal_incompat=hex(incompat), journal_start=start,
        namespace_manifest_preserved=True, outside_partition_preserved=True)
    target.with_suffix('.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    options = parser.parse_args()
    build(options.source, options.target)
