"""Exercise native ext4 through isolated emulated USB BOT/UAS Windows devices."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time

import qemu_lab as lab


def stage(directory, package, case, physical, *, workload=None, extra_files=(), extra_options=None):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        payload = Path(tmp) / 'Ext4Lab'
        payload.mkdir()
        shutil.copytree(package, payload / 'package', ignore=shutil.ignore_patterns('*.pdb'))
        manifest = {file.name: hashlib.sha256(file.read_bytes()).hexdigest()
                    for file in (payload / 'package').iterdir() if file.is_file()}
        (directory / 'package.json').write_text(json.dumps(manifest, indent=2))
        for source in (lab.VM / 'python.zip', lab.VM / 'guest-signing.cer', lab.HERE / 'Start-GuestTest.ps1',
                       lab.HERE.parent / 'native_usb.py', lab.HERE.parent / 'native_geometry.py',
                       lab.HERE.parent / 'native_flush_fault.py'):
            shutil.copyfile(source, payload / source.name)
        for source in extra_files:
            shutil.copyfile(source, payload / source.name)
        shutil.copyfile(workload or lab.HERE / 'Test-NativeUsb.ps1', payload / 'Test-MountedVolume.ps1')
        (payload / 'usb-options.json').write_text(json.dumps({'Case': case, 'PhysicalSector': physical, **(extra_options or {})}))
        env = os.environ.copy()
        env['PSModulePath'] = str(lab.PS.parent / 'Modules')
        subprocess.run([lab.PS, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                        lab.HERE / 'New-AnswerMedia.ps1', '-Destination', Path(tmp) / 'updated.iso',
                        '-Payload', payload, '-CredentialFile', lab.ANSWER.with_suffix('.clixml')], check=True, env=env)
        (Path(tmp) / 'updated.iso').replace(directory / 'updated.iso')


def devices(transport, physical):
    geometry = {'logical_block_size': 512, 'physical_block_size': physical, 'werror': 'report',
                'drive': 'fixture', 'serial': 'EXT4USBPRIVATE'}
    if transport == 'bot':
        return [{'driver': 'usb-storage', 'id': 'usb-fixture', 'bus': 'labxhci.0', 'port': '1', **geometry}]
    if transport == 'scsi':
        return [{'driver': 'scsi-hd', 'id': 'usb-fixture', 'bus': 'labhba.0', 'scsi-id': 0, 'lun': 0, **geometry}]
    return [{'driver': 'usb-uas', 'id': 'usb-fixture', 'bus': 'labxhci.0', 'port': '1'},
            {'driver': 'scsi-hd', 'id': 'usb-lun', 'bus': 'usb-fixture.0', 'scsi-id': 0, 'lun': 0, **geometry}]


def run(directory, package, fixture, transport, case, physical):
    directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, fixture)
    stage(directory, package, case, physical)
    rules = directory / 'flush-error.conf'
    rules.write_text('[inject-error]\nevent = "none"\niotype = "flush"\nerrno = "5"\nonce = "off"\n')
    config = devices(transport, physical)
    original = lab.drive

    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original(path, fmt, id, slot, optical, boot)
        base = {'driver': 'vpc', 'node-name': 'fixture-base', 'file': {'driver': 'file', 'filename': str(path)}}
        top = {'driver': 'raw', 'node-name': 'fixture', 'file': 'fixture-base'}
        controller = 'mptsas1068,id=labhba' if transport == 'scsi' else 'qemu-xhci,id=labxhci'
        args = ['-blockdev', json.dumps(base), '-blockdev', json.dumps(top), '-device', controller]
        for device in config:
            args += ['-device', ','.join(str(value) if key == 'driver' else f'{key}={value}' for key, value in device.items())]
        return args

    lab.drive = drive
    outcome = []

    def boot():
        try:
            outcome.append(lab.boot('Mount', 'whpx', directory))
        except Exception as error:
            outcome.append(str(error))

    worker = threading.Thread(target=boot)
    worker.start()
    events, observations = [], []
    connection = None
    detached = reattached = armed = False
    application = None
    deadline = time.monotonic() + 720
    try:
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            monitor = directory / 'monitor.json'
            if not monitor.exists():
                continue
            if connection is None:
                state = json.loads(monitor.read_text())
                try:
                    connection = lab.monitor(state['port'], events.append)
                    qmp = connection.__enter__()
                except OSError:
                    connection = None
                    continue
            try:
                qmp('query-status')
            except (OSError, ValueError):
                break
            serial = directory / 'mount-serial.log'
            output = serial.read_text(errors='replace') if serial.exists() else ''
            if case == 'reattach' and not detached and 'EXT4LAB USB_DETACH_READY' in output:
                qmp('device_del', {'id': 'usb-fixture'})
                detached = True
                observations.append({'phase': 'detach-command', 'blocks': qmp('query-block')})
            if detached and not reattached and 'EXT4LAB USB_DETACHED' in output:
                for device in config:
                    qmp('device_add', device)
                if transport == 'uas':
                    qmp('qom-set', {'path': '/machine/peripheral/usb-fixture', 'property': 'attached', 'value': True})
                reattached = True
                observations.append({'phase': 'reattach-command', 'blocks': qmp('query-block')})
            if case == 'flush' and not armed and 'APP_FAULT_ARM_FLUSH' in output:
                qmp('stop')
                qmp('blockdev-add', {'driver': 'blkdebug', 'node-name': 'fault-barrier',
                                     'config': str(rules), 'image': 'fixture-base'})
                qmp('blockdev-reopen', {'options': [{'driver': 'raw', 'node-name': 'fixture', 'file': 'fault-barrier'}]})
                observations.append({'phase': 'flush-armed', 'nodes': qmp('query-named-block-nodes', {'flat': True})})
                qmp('cont')
                armed = True
            if case == 'flush' and 'EXT4LAB USB_FLUSH_READY' in output:
                lines = [line.partition('APP_FAULT_REPORT ')[2] for line in output.splitlines() if 'APP_FAULT_REPORT ' in line]
                application = json.loads(lines[-1])
                observations.append({'phase': 'failed-flush', 'status': qmp('query-status'),
                                     'statistics': qmp('query-blockstats'), 'blocks': qmp('query-block')})
                qmp('quit')
                break
    finally:
        if connection is not None:
            with contextlib.suppress(OSError, ValueError):
                if worker.is_alive():
                    qmp('quit')
            with contextlib.suppress(OSError, ValueError):
                connection.__exit__(None, None, None)
        worker.join(timeout=30)
        lab.drive = original
        (directory / 'qmp-evidence.json').write_text(json.dumps({'events': events, 'observations': observations}, indent=2))
    shutil.copyfile(directory / 'fixture.vhd', directory / 'capture.vhd')
    serial = (directory / 'mount-serial.log').read_text(errors='replace')
    report = {'transport': transport, 'physical_sector': physical, 'logical_sector': 512, 'case': case,
              'driver_sha256': json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys'],
              'fixture_before_sha256': (directory / 'fixture.sha256').read_text(),
              'fixture_after_sha256': lab.fixture_digest(directory / 'capture.vhd').hex(),
              'windows_geometry': re.findall(r'USB_GEOMETRY[^\r\n]*', serial),
              'outcome': outcome, 'detached': detached, 'reattached': reattached, 'flush_filter_armed': armed}
    (directory / 'usb-report.json').write_text(json.dumps(report, indent=2))
    if worker.is_alive():
        raise RuntimeError('USB guest did not stop')
    certify(directory)


def certify(directory):
    """Recheck preserved live evidence without starting another guest."""
    report = json.loads((directory / 'usb-report.json').read_text())
    case, transport = report['case'], report['transport']
    serial = (directory / 'mount-serial.log').read_text(errors='replace')
    evidence = json.loads((directory / 'qmp-evidence.json').read_text())
    events, observations = evidence['events'], evidence['observations']
    if lab.fixture_digest(directory / 'capture.vhd').hex() != report['fixture_after_sha256']:
        raise ValueError('The preserved capture changed after its measured run')
    report['test_media_sha256'] = hashlib.sha256((directory / 'updated.iso').read_bytes()).hexdigest()
    if case == 'flush':
        lines = [line.partition('APP_FAULT_REPORT ')[2] for line in serial.splitlines() if 'APP_FAULT_REPORT ' in line]
        if not report['flush_filter_armed'] or not lines or 'EXT4LAB USB_FLUSH_READY' not in serial:
            raise RuntimeError(f'No verified USB flush error propagation: {report["outcome"]}')
        application = json.loads(lines[-1])
        steps = {step['operation']: step for step in application['steps']}
        if (not steps['initial_flush']['success'] or steps['write']['success'] or not steps['write']['error'] or
            steps['write']['bytes'] or steps['write_after_error']['bytes'] or
            any(steps[name]['success'] or not steps[name]['error'] for name in
                ('application_flush', 'write_after_error', 'flush_after_error'))):
            raise ValueError('Incorrect native write/flush failure or missing fencing')
        stats = next(row['stats'] for row in observations[-1]['statistics'] if row.get('node-name') == 'fixture')
        rules = (directory / 'flush-error.conf').read_text()
        if rules != '[inject-error]\nevent = "none"\niotype = "flush"\nerrno = "5"\nonce = "off"\n':
            raise ValueError('The recorded fault was not configured as flush-only EIO')
        if not stats['failed_flush_operations'] or stats['failed_rd_operations']:
            raise ValueError('Expected actual failed flushes and no failed reads')
        # SCSI quick-removal policy can disable WCE. A write request then
        # includes a flush/FUA and is itself counted failed on flush EIO.
        report.update(application=application, device_flush_failures=stats['failed_flush_operations'],
                      device_write_failures=stats['failed_wr_operations'],
                      write_failure_accounting='SCSI writes can include an internal flush/FUA; injected errors are flush-only')
        probes = [line.partition('USB_FLUSH_PROBE_REPORT ')[2] for line in serial.splitlines() if 'USB_FLUSH_PROBE_REPORT ' in line]
        if not probes:
            raise ValueError('Missing identity-validated SCSI target flush probe')
        probe = json.loads(probes[-1])
        results = [entry for path in probe['paths'] for entry in path['probes'] if entry['operation'] == 'scsi_synchronize_cache_10']
        if len(results) != 2 or any(entry['ntstatus'] == '0x00000000' and entry['scsi_status'] == 0 for entry in results):
            raise ValueError('A SCSI target flush incorrectly succeeded under persistent EIO')
        report['scsi_flush_probes'] = probe
        # Keep the existing independent Linux application-fault oracle usable.
        oracle_input = dict(application, driver_sha256=report['driver_sha256'], transport=transport,
                            device_flush_failures=stats['failed_flush_operations'],
                            device_write_failures=stats['failed_wr_operations'])
        (directory / 'application-report.json').write_text(json.dumps(oracle_input, indent=2))
        shutil.copyfile(directory / 'capture.vhd', directory / 'failed-application.vhd')
    elif report['outcome'] != [True] or 'EXT4LAB USB_HEALTHY_PASSED' not in serial:
        raise RuntimeError(f'USB healthy workload failed: {report["outcome"]}')
    if case == 'reattach' and (not report['reattached'] or 'EXT4LAB USB_REATTACH_PASSED' not in serial or
                             not any(event.get('event') == 'DEVICE_DELETED' and
                                     event.get('data', {}).get('device') == 'usb-fixture' for event in events)):
        raise RuntimeError('Physical USB detach/reattach not demonstrated')
    report['passed'] = True
    (directory / 'usb-report.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name')
    parser.add_argument('--package-dir', type=Path)
    parser.add_argument('--verify-capture', type=Path, help='Recheck preserved evidence without booting')
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/ext4-native.vhd')
    parser.add_argument('--transport', choices=('bot', 'uas', 'scsi'), default='bot')
    parser.add_argument('--case', choices=('healthy', 'reattach', 'flush'), default='healthy')
    parser.add_argument('--physical-sector', type=int, choices=(512, 4096), default=4096)
    args = parser.parse_args()
    if args.verify_capture:
        certify(args.verify_capture)
        raise SystemExit(0)
    if not args.package_dir or not args.run_name or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a fresh lowercase run name')
    run(lab.LAB / 'usb-runs' / args.run_name, args.package_dir, args.fixture, args.transport, args.case, args.physical_sector)
