"""Private NVMe frontend for the existing native storage durability workload."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil

import qemu_usb_lab as storage

ORIGINAL_BOOT = storage.lab.boot
ORIGINAL_CERTIFY = storage.certify


def traced_boot(stage, accelerator, directory):
    events = directory / 'nvme-trace-events.txt'
    events.write_text('\n'.join(('pci_nvme_io_cmd', 'pci_nvme_flush_ns',
                                  'pci_nvme_err_req_status', 'pci_nvme_err_aio')) + '\n')
    original = storage.lab.subprocess.Popen
    def launch(command, *args, **kwargs):
        if Path(command[0]).name == 'qemu-system-x86_64.exe':
            command = [*command, '-trace',
                       f'events={events.as_posix()},file={(directory / "nvme-trace.log").as_posix()}']
        return original(command, *args, **kwargs)
    storage.lab.subprocess.Popen = launch
    try:
        return ORIGINAL_BOOT(stage, accelerator, directory)
    finally:
        storage.lab.subprocess.Popen = original


def certify_nvme(directory):
    report = json.loads((directory / 'usb-report.json').read_text())
    if report['case'] != 'flush':
        return ORIGINAL_CERTIFY(directory)
    if report['transport'] != 'nvme' or not report['flush_filter_armed']:
        raise ValueError('Missing actual NVMe flush-fault activation')
    if storage.lab.fixture_digest(directory / 'capture.vhd').hex() != report['fixture_after_sha256']:
        raise ValueError('The preserved NVMe capture changed')
    expected = '[inject-error]\nevent = "none"\niotype = "flush"\nerrno = "5"\nonce = "off"\n'
    if (directory / 'flush-error.conf').read_text() != expected:
        raise ValueError('NVMe fault configuration was not flush-only EIO')
    serial = (directory / 'mount-serial.log').read_text(errors='replace')
    rows = [line.partition('APP_FAULT_REPORT ')[2] for line in serial.splitlines()
            if 'APP_FAULT_REPORT ' in line]
    application = json.loads(rows[-1])
    steps = {row['operation']: row for row in application['steps']}
    if (not steps['initial_flush']['success'] or steps['write']['success'] or
        not steps['write']['error'] or steps['write']['bytes'] or steps['write_after_error']['bytes'] or
        any(steps[name]['success'] or not steps[name]['error'] for name in
            ('application_flush', 'write_after_error', 'flush_after_error'))):
        raise ValueError('NVMe failed durability was acknowledged or the writer was not fenced')
    evidence = json.loads((directory / 'qmp-evidence.json').read_text())
    stats = next(row['stats'] for row in evidence['observations'][-1]['statistics']
                 if row.get('node-name') == 'fixture')
    if stats['failed_rd_operations'] or stats['failed_wr_operations']:
        raise ValueError('Unexpected independent NVMe read/write failures')
    # QEMU's NVMe flush uses blk_aio_flush without block_acct_start. Preserve
    # its zero flush counter and establish actual backend EIO from trace events.
    trace = (directory / 'nvme-trace.log').read_text(errors='replace')
    active, failures = {}, []
    for line in trace.splitlines():
        command = re.search(r'pci_nvme_io_cmd cid (\d+) nsid 0x([0-9a-f]+).* opc 0x([0-9a-f]+)', line)
        if command:
            active[int(command[1])] = (int(command[2], 16), int(command[3], 16))
        error = re.search(r"pci_nvme_err_aio cid (\d+) err '([^']+)' status 0x([0-9a-f]+)", line)
        if error and active.get(int(error[1])) == (1, 0):
            if error[2].lower() not in ('input/output error', 'i/o error') or int(error[3], 16) != 0x280:
                raise ValueError('The NVMe flush failed for a different reason than backend EIO')
            failures.append(line)
    if not failures or 'pci_nvme_flush_ns nsid 0x1' not in trace:
        raise ValueError('No traced namespace flush with actual backend EIO')
    probes = [line.partition('USB_FLUSH_PROBE_REPORT ')[2] for line in serial.splitlines()
              if 'USB_FLUSH_PROBE_REPORT ' in line]
    probe = json.loads(probes[-1])
    targets = [row for path in probe['paths'] for row in path['probes']
               if row['operation'] == 'scsi_synchronize_cache_10']
    if len(targets) != 2 or any(row['ntstatus'] != '0x00000000' or row['scsi_status'] != 2
                               or row['returned'] < 56 for row in targets):
        raise ValueError('Missing target CHECK CONDITION despite successful pass-through transport')
    report.update(application=application, scsi_flush_probes=probe,
                  device_flush_failures=stats['failed_flush_operations'],
                  device_write_failures=stats['failed_wr_operations'],
                  nvme_backend_flush_eio=len(failures), nvme_flush_error_trace=failures,
                  nvme_trace_sha256=hashlib.sha256((directory / 'nvme-trace.log').read_bytes()).hexdigest(),
                  accounting='QEMU NVMe flush has no block accounting; actual EIO is proven by command and completion traces',
                  test_media_sha256=hashlib.sha256((directory / 'updated.iso').read_bytes()).hexdigest(),
                  passed=True)
    (directory / 'usb-report.json').write_text(json.dumps(report, indent=2))
    oracle = dict(application, driver_sha256=report['driver_sha256'], transport='nvme',
                  nvme_backend_flush_eio=len(failures), device_flush_failures=stats['failed_flush_operations'])
    (directory / 'application-report.json').write_text(json.dumps(oracle, indent=2))
    shutil.copyfile(directory / 'capture.vhd', directory / 'failed-application.vhd')
    print(f'NVMe persistent flush EIO: {len(failures)} traced backend errors, native errors/fencing and target CHECK CONDITION passed.', flush=True)


def devices(transport, physical):
    if transport != 'nvme' or physical not in (512, 4096):
        raise ValueError('This probe uses a native 512-byte NVMe namespace')
    return [{'driver': 'nvme', 'id': 'nvme-fixture', 'drive': 'fixture',
             'serial': 'EXT4NVMEPRIVATE', 'logical_block_size': 512,
             'physical_block_size': 512}]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name')
    parser.add_argument('--package-dir', type=Path)
    parser.add_argument('--case', choices=('healthy', 'flush'))
    parser.add_argument('--verify-capture', type=Path, help='Recheck preserved traces without booting')
    parser.add_argument('--fixture', type=Path, default=storage.lab.BUILD / 'tests/ext4-native-512n.vhd')
    parser.add_argument('--reported-sector', type=int, choices=(512, 4096), default=4096,
                        help='Expected Windows report, not a namespace AWUPF guarantee')
    args = parser.parse_args()
    if args.verify_capture:
        certify_nvme(args.verify_capture)
        raise SystemExit(0)
    if not args.package_dir or not args.case or not args.run_name or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a fresh lowercase run name, package directory, and test case')
    storage.devices = devices
    storage.lab.boot = traced_boot
    storage.certify = certify_nvme
    storage.run(storage.lab.LAB / 'nvme-runs' / args.run_name, args.package_dir,
                args.fixture, 'nvme', args.case, args.reported_sector)
