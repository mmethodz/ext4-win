"""Read error logs from one preserved disposable USB guest without retrying mount."""
import argparse
import json
from pathlib import Path
import shutil

import qemu_lab as lab
from qemu_usb_lab import devices, stage


def inspect(directory, package, transport, physical, controller='qemu-xhci'):
    if not (directory / 'usb-report.json').is_file():
        raise ValueError('Expected a preserved private USB run')
    saved = directory / 'initial-test.iso'
    if not saved.exists():
        shutil.copyfile(directory / 'updated.iso', saved)
    stage(directory, package, 'healthy', physical, workload=lab.HERE / 'Inspect-NativeUsb.ps1')
    original = lab.drive

    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original(path, fmt, id, slot, optical, boot)
        node = {'driver': 'vpc', 'node-name': 'fixture', 'file': {'driver': 'file', 'filename': str(path)}}
        args = ['-blockdev', json.dumps(node), '-device', controller + ',id=labxhci']
        for device in devices(transport, physical):
            args += ['-device', ','.join(str(value) if key == 'driver' else f'{key}={value}' for key, value in device.items())]
        return args

    lab.drive = drive
    try:
        lab.boot('Mount', 'whpx', directory)
    finally:
        lab.drive = original


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--package-dir', type=Path, required=True)
    parser.add_argument('--transport', choices=('bot', 'uas'), default='bot')
    parser.add_argument('--physical-sector', type=int, choices=(512, 4096), default=512)
    parser.add_argument('--controller', choices=('qemu-xhci', 'nec-usb-xhci'), default='qemu-xhci')
    args = parser.parse_args()
    inspect(args.directory, args.package_dir, args.transport, args.physical_sector, args.controller)
