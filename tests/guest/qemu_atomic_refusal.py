"""Verify that a checksummed 512n fixture remains byte-identical after write refusal."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct

import qemu_lab as lab
from qemu_write_lab import stage_media
from image_lifecycle import fresh_image_run

OWNED_IMAGES = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def verify(name, crash, keep_images=False):
    directory = lab.LAB / 'atomicity-runs' / name
    with fresh_image_run(directory, OWNED_IMAGES, producer='qemu_atomic_refusal', keep_images=keep_images) as images:
        return _verify(directory, crash, images)


def _verify(directory, crash, images):
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, lab.BUILD / 'tests/ext4-native.vhd')
    fixture = directory / 'fixture.vhd'
    if crash:
        if not crash.is_file() or crash.stat().st_size != 64 * 1024**2:
            raise ValueError('Expected a private 64 MiB Linux crash capture')
        with crash.open('rb') as source, fixture.open('r+b') as out:
            out.seek(1024**2)
            shutil.copyfileobj(source, out)
    with fixture.open('rb') as source:
        source.seek(1024**2 + 1024 + 96)
        incompat, rocompat = struct.unpack('<II', source.read(8))
    if bool(incompat & 4) != bool(crash) or not rocompat & 0x400:
        raise ValueError('Unexpected recovery or metadata checksum flags')
    digest = lab.fixture_digest(fixture)
    stage_media(directory, {'AtomicRefusal': True, 'DirtyInput': bool(crash)})
    original = lab.drive

    def drive(path, fmt, id, slot, optical=False, boot=None):
        args = original(path, fmt, id, slot, optical, boot)
        if id == 'fixture':
            args[-1] = args[-1].replace('physical_block_size=4096', 'physical_block_size=512')
        return args

    lab.drive = drive
    try:
        images.guest_launch()
        if not lab.boot('Mount', 'whpx', directory):
            raise RuntimeError('The guest did not finish its refusal probe')
    finally:
        lab.drive = original
    if lab.fixture_digest(fixture) != digest:
        raise ValueError('The refused volume changed on disk')
    (directory/'atomic-refusal.json').write_text(json.dumps(dict(passed=True,
        dirty_input=bool(crash), before_and_after_sha256=digest.hex()), indent=2))
    print(f'Windows refused writable mount, SHA-256 unchanged {digest.hex()}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--crash', type=Path)
    parser.add_argument('--keep-images', action='store_true', help='Retain run-owned images after completion or failure')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a fresh lowercase run name')
    verify(args.run_name, args.crash, args.keep_images)
