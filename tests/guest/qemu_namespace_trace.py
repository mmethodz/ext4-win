"""Record ordinary namespace transactions from one native Windows guest."""
import argparse
import json
from pathlib import Path
import re
import shutil

import qemu_lab as lab
from qemu_active_journal import inode_layout
from qemu_write_lab import bounded_boot, stage_media
from image_lifecycle import fresh_image_run

OWNED_IMAGES = ('fixture.vhd', 'before.vhd', 'spacer.raw',
                'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def record(directory, fixture, keep_images=False):
    with fresh_image_run(directory, OWNED_IMAGES, producer='qemu_namespace_trace',
            handoff=('before.vhd', 'fixture.vhd'), keep_images=keep_images) as images:
        return _record(directory, fixture, images)


def _record(directory, fixture, images):
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, fixture)
    shutil.copyfile(directory / 'fixture.vhd', directory / 'before.vhd')
    stage_media(directory, {}, workload=lab.HERE / 'Test-NamespaceTrace.ps1',
                extra_files=(lab.HERE.parent / 'namespace_trace.py',))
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
                f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size=4096,logical_block_size=512']

    signature = json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys']
    lab.drive = drive
    try:
        images.guest_launch()
        if not bounded_boot('Mount', 'whpx', directory):
            raise RuntimeError('The namespace workload did not complete')
    finally:
        lab.drive = original
    output = (directory / 'mount-serial.log').read_text(errors='replace')
    operations = re.findall(r'^NAMESPACE_ACK (\d+) (\w+)$', output, re.MULTILINE)
    if operations != [(str(i + 1), name) for i, name in enumerate(
            ('mkdir', 'create', 'write', 'rename', 'unlink', 'rmdir'))]:
        raise ValueError(f'Unexpected application acknowledgements {operations}')
    layout = inode_layout(directory / 'before.vhd')
    layout.update(driver_sha256=signature, operations=operations)
    (directory / 'layout.json').write_text(json.dumps(layout))
    print(f'Recorded {log.stat().st_size} bytes and six acknowledged namespace operations.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/ext4-native.vhd')
    parser.add_argument('--keep-images', action='store_true', help='Retain all run-owned images, including failed runs')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a lowercase run name')
    record(lab.LAB / 'namespace-traces' / args.run_name, args.fixture, args.keep_images)
