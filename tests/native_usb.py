"""Small durable namespace workload for an isolated USB-backed ext4 lab disk."""
import argparse
import os
import json
import sys
from pathlib import Path

DATA = (bytes(range(256)) * 256)[:8197]
APPEND = b'after USB reattach\n'


def run(root, stage):
    if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n':
        raise ValueError('Not the private ext4 test fixture')
    renamed = root / 'usb-renamed.bin'
    if stage == 'write':
        created = root / 'usb-created.bin'
        with created.open('xb') as file:
            file.write(bytes(range(256)) * 256)
            file.flush()
            os.fsync(file.fileno())
        created.rename(renamed)
        with renamed.open('r+b') as file:
            file.truncate(len(DATA))
            file.flush()
            os.fsync(file.fileno())
        if renamed.read_bytes() != DATA:
            raise ValueError('USB create/rename/truncate contents differ')
    else:
        if renamed.read_bytes() != DATA:
            raise ValueError('USB reattach lost acknowledged file data')
        with renamed.open('ab') as file:
            file.write(APPEND)
            file.flush()
            os.fsync(file.fileno())
        renamed.rename(root / 'usb-reattached.bin')
        if (root / 'usb-reattached.bin').read_bytes() != DATA + APPEND:
            raise ValueError('USB reattach append/rename failed')
    print(f'USB_WORKLOAD {stage} passed', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('write', 'reattach', 'probe'))
    parser.add_argument('root', type=Path)
    parser.add_argument('--disk', type=int)
    parser.add_argument('--partition', type=int)
    parser.add_argument('--partition-guid')
    args = parser.parse_args()
    if args.stage == 'probe':
        # The guest uses Python's isolated embeddable distribution.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from native_flush_fault import flush_diagnostics
        result = flush_diagnostics(args.root, args.disk, args.partition, args.partition_guid, scsi_only=True)
        print('USB_FLUSH_PROBE_REPORT ' + json.dumps(result), flush=True)
    else:
        run(args.root, args.stage)
