"""Validate isolated USB Windows ext4 results with stock Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile

from native_usb import DATA, APPEND
from verify_mount_flush import command, CHECKS


def verify(folder):
    report = json.loads((folder / 'usb-report.json').read_text())
    if not report.get('passed'):
        raise ValueError('USB guest test did not pass')
    if report['case'] == 'flush':
        from verify_native_app_fault import verify as application_verify
        application_verify(folder)
        return
    CHECKS.clear()
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        image = work / 'usb.raw'
        with (folder / 'capture.vhd').open('rb') as source, image.open('xb') as destination:
            source.seek(1024**2)
            for block in range(64):
                data = source.read(1024**2)
                if len(data) != 1024**2:
                    raise ValueError('Incomplete private USB image')
                destination.write(data)
        if hashlib.sha256(image.read_bytes()).hexdigest() != report['fixture_after_sha256']:
            raise ValueError('USB capture hash mismatch')
        command(['e2fsck', '-fn', str(image)])
        root = work / 'root'
        root.mkdir()
        command(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', str(image), str(root)])
        try:
            name, expected = ('usb-reattached.bin', DATA + APPEND) if report['case'] == 'reattach' else ('usb-renamed.bin', DATA)
            if (root / name).read_bytes() != expected:
                raise ValueError('Linux read different acknowledged USB file contents')
            if (root / 'private/owner.txt').read_bytes() != b'owner\n':
                raise ValueError('USB test changed unrelated fixture contents')
            if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n':
                raise ValueError('USB fixture marker changed')
            with (root / 'linux-after-usb').open('xb') as file:
                file.write(b'Linux accepted native Windows USB filesystem writes\n')
                file.flush()
                os.fsync(file.fileno())
        finally:
            command(['umount', str(root)])
        command(['e2fsck', '-fn', str(image)])
    result = {'driver_sha256': report['driver_sha256'], 'case': report['case'], 'transport': report['transport'],
              'logical_sector': report['logical_sector'], 'physical_sector': report['physical_sector'],
              'linux_kernel_mount_write_unmount': 'passed', 'strict_e2fsck_before_after': 'passed',
              'kernel': os.uname().release, 'commands': CHECKS}
    (folder / 'linux-usb-oracle.json').write_text(json.dumps(result, indent=2))
    print(f'{folder.name}: Linux contents/write and strict e2fsck before/after passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures', nargs='+', type=Path)
    for folder in parser.parse_args().captures:
        verify(folder)
