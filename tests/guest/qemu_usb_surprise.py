"""Physically remove an open USB disk, then attach independently identified media."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import threading
import time
import uuid

import qemu_lab as lab
from qemu_usb_lab import devices, stage


def identity(path):
    if not path.is_file() or path.stat().st_size != 69632512:
        raise ValueError('Expected the generated private fixed VHD')
    with path.open('rb') as source:
        source.seek(512)
        if source.read(8) != b'EFI PART':
            raise ValueError('Expected GPT')
        source.seek(1040)
        part = str(uuid.UUID(bytes_le=source.read(16)))
        source.seek(1024**2 + 1024)
        superblock = source.read(1024)
    if struct.unpack_from('<H', superblock, 56)[0] != 0xef53 or struct.unpack_from('<I', superblock, 100)[0] & 0x400:
        raise ValueError('Expected the generated checksum-free ext4 fixture')
    return {'partition': part, 'uuid': str(uuid.UUID(bytes=superblock[104:120]))}


def run(directory, package, original_fixture, replacement_fixture):
    old, new = identity(original_fixture), identity(replacement_fixture)
    if old['partition'] == new['partition'] or old['uuid'] == new['uuid']:
        raise ValueError('Replacement must have independent GPT and ext4 identities')
    directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, original_fixture)
    shutil.copyfile(replacement_fixture, directory / 'replacement.vhd')
    options = dict(OriginalPartition=old['partition'], OriginalUuid=old['uuid'],
                   ReplacementPartition=new['partition'], ReplacementUuid=new['uuid'])
    stage(directory, package, 'surprise', 512, workload=lab.HERE / 'Test-NativeUsbSurprise.ps1',
          extra_files=(lab.HERE.parent / 'native_usb_surprise.py',), extra_options=options)
    (directory / 'identities.json').write_text(json.dumps(options, indent=2))
    original_drive = lab.drive

    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original_drive(path, fmt, id, slot, optical, boot)
        node = {'driver': 'vpc', 'node-name': 'fixture', 'file': {'driver': 'file', 'filename': str(path)}}
        args = ['-blockdev', json.dumps(node), '-device', 'qemu-xhci,id=labxhci']
        for device in devices('bot', 512):
            args += ['-device', ','.join(str(value) if key == 'driver' else f'{key}={value}' for key, value in device.items())]
        return args

    lab.drive = drive
    outcome, events, observations = [], [], []

    def boot():
        try:
            outcome.append(lab.boot('Mount', 'whpx', directory))
        except Exception as error:
            outcome.append(str(error))

    worker = threading.Thread(target=boot)
    worker.start()
    connection = None
    detached = attached = False
    deadline = time.monotonic() + 720
    try:
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            monitor = directory / 'monitor.json'
            if not monitor.exists():
                continue
            if connection is None:
                try:
                    connection = lab.monitor(json.loads(monitor.read_text())['port'], events.append)
                    qmp = connection.__enter__()
                except OSError:
                    connection = None
                    continue
            try:
                qmp('query-status')
            except (OSError, ValueError):
                break
            log = directory / 'mount-serial.log'
            text = log.read_text(errors='replace') if log.exists() else ''
            if not detached and 'EXT4LAB USB_SURPRISE_READY' in text:
                observations.append({'phase': 'acknowledged-open-handle', 'blocks': qmp('query-block'),
                                     'statistics': qmp('query-blockstats')})
                qmp('device_del', {'id': 'usb-fixture'})
                detached = True
            removed = any(event.get('event') == 'DEVICE_DELETED' and event.get('data', {}).get('device') == 'usb-fixture' for event in events)
            if detached and removed and not attached and 'EXT4LAB USB_SURPRISE_DETACHED' in text:
                # Close the disconnected old backend before placing different
                # media at the same USB port and serial. No old image is reused.
                qmp('blockdev-del', {'node-name': 'fixture'})
                shutil.copyfile(directory / 'fixture.vhd', directory / 'old-capture.vhd')
                observations.append({'phase': 'old-backend-closed', 'old_sha256': lab.fixture_digest(directory / 'old-capture.vhd').hex()})
                qmp('blockdev-add', {'driver': 'vpc', 'node-name': 'replacement',
                                     'file': {'driver': 'file', 'filename': str(directory / 'replacement.vhd')}})
                device = devices('bot', 512)[0]
                device['drive'] = 'replacement'
                qmp('device_add', device)
                observations.append({'phase': 'different-media-attached', 'blocks': qmp('query-block')})
                attached = True
    finally:
        if connection is not None:
            with contextlib.suppress(OSError, ValueError):
                if worker.is_alive():
                    qmp('quit')
            with contextlib.suppress(OSError, ValueError):
                connection.__exit__(None, None, None)
        worker.join(timeout=30)
        lab.drive = original_drive
        (directory / 'qmp-surprise.json').write_text(json.dumps({'events': events, 'observations': observations}, indent=2))
    shutil.copyfile(directory / 'replacement.vhd', directory / 'replacement-capture.vhd')
    if not (directory / 'old-capture.vhd').exists():
        shutil.copyfile(directory / 'fixture.vhd', directory / 'old-capture.vhd')
    with (directory / 'old-capture.vhd').open('rb') as source:
        source.seek(1024**2 + 1024 + 96)
        recovery = bool(struct.unpack('<I', source.read(4))[0] & 4)
    log = (directory / 'mount-serial.log').read_text(errors='replace')
    rows = [line.partition('USB_SURPRISE_REPORT ')[2] for line in log.splitlines() if 'USB_SURPRISE_REPORT ' in line]
    report = dict(driver_sha256=json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys'], identities=options,
                  outcome=outcome, detached=detached, attached_replacement=attached, old_needs_recovery=recovery,
                  old_sha256=lab.fixture_digest(directory / 'old-capture.vhd').hex(),
                  replacement_sha256=lab.fixture_digest(directory / 'replacement-capture.vhd').hex(),
                  test_media_sha256=hashlib.sha256((directory / 'updated.iso').read_bytes()).hexdigest())
    if rows:
        report['guest'] = json.loads(rows[-1])
    (directory / 'surprise-report.json').write_text(json.dumps(report, indent=2))
    if worker.is_alive() or outcome != [True] or not rows or not attached or not recovery:
        raise RuntimeError(f'Surprise-removal proof incomplete: {outcome}; identities/captures preserved')
    report['passed'] = True
    (directory / 'surprise-report.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--package-dir', type=Path, required=True)
    parser.add_argument('--original', type=Path, default=lab.BUILD / 'tests/ext4-native-512n.vhd')
    parser.add_argument('--replacement', type=Path, default=lab.BUILD / 'tests/ext4-native-usb-replacement.vhd')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a fresh lowercase run name')
    run(lab.LAB / 'usb-surprise-runs' / args.run_name, args.package_dir, args.original, args.replacement)
