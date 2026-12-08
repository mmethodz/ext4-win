"""Record all writes and flushes sent to a private fixture by the mounted Windows driver."""
import argparse
import json
from pathlib import Path
import re
import shutil

import qemu_lab as lab
from qemu_active_journal import inode_layout
from qemu_write_lab import stage_media
from image_lifecycle import fresh_image_run

OWNED_IMAGES = ('fixture.vhd', 'before.vhd', 'spacer.raw',
                'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def record(directory, fixture, physical_sector_size=4096, keep_images=False, *, package_dir=None):
    with fresh_image_run(directory, OWNED_IMAGES, producer='qemu_write_trace',
            handoff=('before.vhd', 'fixture.vhd'), keep_images=keep_images) as images:
        return _record(directory, fixture, physical_sector_size, package_dir, images)


def _record(directory, fixture, physical_sector_size, package_dir, images):
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, fixture)
    shutil.copyfile(directory / 'fixture.vhd', directory / 'before.vhd')
    options = dict(Full=False, Mapped=False, Aliases=False, PowerCut=False, Allocation=True)
    if package_dir is None:
        stage_media(directory, options)
    else:
        stage_media(directory, options, package_dir=package_dir)
    log = directory / 'block-writes.bin'
    log.touch(exist_ok=False)
    original = lab.drive

    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original(path, fmt, id, slot, optical, boot)
        node = {'node-name': 'fixture', 'driver': 'blklogwrites',
                'file': {'driver': 'vpc', 'file': {'driver': 'file', 'filename': str(path)}},
                'log': {'driver': 'file', 'filename': str(log)}, 'log-sector-size': 512}
        return ['-blockdev', json.dumps(node), '-device',
                f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size={physical_sector_size},logical_block_size=512']

    signature = json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys']
    lab.drive = drive
    try:
        images.guest_launch()
        if not lab.boot('Mount', 'whpx', directory):
            raise RuntimeError('The guest failed to complete the application write workload')
    finally:
        lab.drive = original
    info = inode_layout(directory / 'before.vhd')
    info['driver_sha256'] = signature
    info.update(logical_sector_bytes=512, physical_sector_bytes=physical_sector_size,
                partition_offset_bytes=1024**2, partition_bytes=64 * 1024**2)
    (directory / 'layout.json').write_text(json.dumps(info))
    print(f'Recorded {log.stat().st_size} bytes for the native Windows write workload.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/ext4-native.vhd')
    parser.add_argument('--physical-sector-size', type=int, choices=[512, 4096], default=4096)
    parser.add_argument('--keep-images', action='store_true', help='Retain all run-owned images, including failed runs')
    parser.add_argument('--package-dir', type=Path, help='Stage a preserved lab package without replacing the shared package')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a lowercase run name')
    record(lab.LAB / 'write-traces' / args.run_name, args.fixture, args.physical_sector_size, args.keep_images,
           package_dir=args.package_dir)
