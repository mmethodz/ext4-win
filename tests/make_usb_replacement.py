"""Generate and seed a private, independently identified USB replacement fixture."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

from make_fixture import build


def seed(output, existing=False):
    if not existing:
        build(output, metadata_checksums=False)
    if not output.is_file() or output.stat().st_size != 69632512 or output.suffix != '.vhd':
        raise ValueError('Expected the generated private fixed VHD')
    with output.open('rb') as source:
        source.seek(1040)
        partition = str(uuid.UUID(bytes_le=source.read(16)))
        source.seek(1024**2 + 1024 + 104)
        filesystem = str(uuid.UUID(bytes=source.read(16)))
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        image, root = work / 'replacement.raw', work / 'root'
        with output.open('rb') as source, image.open('xb') as destination:
            source.seek(1024**2)
            destination.write(source.read(64 * 1024**2))
        root.mkdir()
        subprocess.run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, root], check=True)
        try:
            if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n' or (root / 'private/owner.txt').read_bytes() != b'owner\n':
                raise ValueError('Replacement must start as an untouched generated fixture')
            if (root / 'usb-media-id').exists():
                raise ValueError('Replacement was already seeded')
            for path, data in ((root / 'private/owner.txt', b'replacement-owner\n'),
                               (root / 'usb-media-id', ('replacement ' + filesystem + '\n').encode())):
                with path.open('wb') as file:
                    file.write(data)
                    file.flush()
                    os.fsync(file.fileno())
        finally:
            subprocess.run(['umount', root], check=True)
        subprocess.run(['e2fsck', '-fn', image], check=True)
        with output.open('r+b') as destination, image.open('rb') as source:
            destination.seek(1024**2)
            shutil.copyfileobj(source, destination)
    output.with_suffix('.identity.json').write_text(json.dumps({'partition_guid': partition, 'ext4_uuid': filesystem}, indent=2))
    print(f'Replacement partition {partition}, ext4 {filesystem}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--seed-existing', action='store_true', help='Seed a freshly generated, untouched standard fixture')
    args = parser.parse_args()
    seed(args.output.resolve(), args.seed_existing)
