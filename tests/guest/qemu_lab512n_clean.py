"""Exercise only a UUID-bound experimental 512n package, recording both boots."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import qemu_lab as lab
from qemu_active_journal import inode_layout
from qemu_write_lab import bounded_boot, stage_media
from image_lifecycle import fresh_image_run

OWNED = ('fixture.vhd', 'before.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def run(directory, fixture, package):
    with fresh_image_run(directory, OWNED, producer='qemu_lab512n_clean') as images:
        if (lab.LAB / 'stage.txt').read_text().strip() != 'Complete':
            raise RuntimeError('Prepare the initial read-only Windows guest first.')
        with fixture.open('rb') as source:
            source.seek(1024**2 + 1024)
            superblock = source.read(1024)
        if superblock[120:136].split(b'\0')[0] != b'EXT4LAB512N_TEST':
            raise RuntimeError('Experimental run requires the explicitly labelled generated fixture.')
        if not (package / 'LAB-512N-DO-NOT-INSTALL.txt').is_file():
            raise RuntimeError('Experimental run requires the separately marked lab package.')
        shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
        lab.prepare_disks(directory, fixture)
        shutil.copyfile(directory / 'fixture.vhd', directory / 'before.vhd')
        options = dict(Full=False, Mapped=True, Aliases=False, PowerCut=False,
                       Allocation=True, Rename=True, Unlink=True, Directory=True)
        stage_media(directory, options, package_dir=package)
        signature = json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys']
        layout = inode_layout(directory / 'before.vhd')
        layout.update(driver_sha256=signature, physical_sector_size=512,
                      logical_sector_bytes=512, physical_sector_bytes=512,
                      partition_offset_bytes=1048576, partition_bytes=67108864,
                      primary_tail_sha256=hashlib.sha256(superblock[512:]).hexdigest())
        (directory / 'layout.json').write_text(json.dumps(layout, indent=2))
        original_drive = lab.drive
        current_log = None

        def drive(path, fmt, id, slot, optical=False, boot=None):
            if id != 'fixture':
                return original_drive(path, fmt, id, slot, optical, boot)
            node = {'node-name': 'fixture', 'driver': 'blklogwrites',
                    'file': {'driver': 'vpc', 'file': {'driver': 'file', 'filename': str(path)}},
                    'log': {'driver': 'file', 'filename': str(current_log)}, 'log-sector-size': 512}
            return ['-blockdev', json.dumps(node), '-device',
                    f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size=512,logical_block_size=512']

        lab.drive = drive
        logs = ('block-writes.bin', 'restore-block-writes.bin')
        try:
            for stage, name in zip(('Mount', 'Restore'), logs):
                current_log = directory / name
                current_log.touch(exist_ok=False)
                images.guest_launch()
                if not bounded_boot(stage, 'whpx', directory):
                    raise RuntimeError('Unexpected experimental guest reboot.')
        finally:
            lab.drive = original_drive
        # Both consumers finish before the image-owner context removes its outputs.
        sys.path.insert(0, str(lab.HERE.parent))
        from check_lab_super_trace import check_directory
        check_directory(directory, logs=logs, after='fixture.vhd')
        wsl_root = '/mnt/' + lab.ROOT.drive[0].lower() + lab.ROOT.as_posix()[2:]
        wsl_fixture = wsl_root + '/' + (directory / 'fixture.vhd').relative_to(lab.ROOT).as_posix()
        with (directory / 'linux-clean.log').open('w') as output:
            subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'python3',
                            wsl_root + '/tests/native_rw.py', 'linux', wsl_fixture,
                            '--allocation', '--rename', '--unlink', '--directory', '--mapped'],
                           stdout=output, stderr=subprocess.STDOUT, check=True)
        result = dict(driver_sha256=signature, physical_sector=512, logical_sector=512,
                      filesystem_block=4096, label='EXT4LAB512N_TEST', experimental=True,
                      windows_clean_write_and_cold_read='passed', physical_superblock_trace='passed',
                      stock_linux_read_write_and_strict_fsck='passed', logs=list(logs),
                      resulting_partition_sha256=lab.fixture_digest(directory / 'fixture.vhd').hex())
        (directory / 'lab512n-result.json').write_text(json.dumps(result, indent=2))
        print('Experimental UUID-bound512n clean roundtrip, physical trace and strict Linux checks passed.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--package-dir', required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Use a bounded lowercase run name.')
    run(lab.LAB / 'lab512n-runs' / args.run_name, args.fixture, args.package_dir)


if __name__ == '__main__':
    main()
