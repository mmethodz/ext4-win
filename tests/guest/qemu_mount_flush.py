"""Fail every actual fixture flush from boot; verify writable mount stays hidden."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import threading
import time

import qemu_lab as lab
from qemu_replay_fault import stage_recovery


def run(directory, dirty=False):
    directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, lab.BUILD / 'tests/ext4-native.vhd')
    fixture = directory / 'fixture.vhd'
    if dirty:
        crash = lab.BUILD / 'tests/linux-rename/crash.raw'
        if crash.stat().st_size != 64 * 1024**2:
            raise ValueError('Expected the private Linux crash fixture')
        with fixture.open('r+b') as out, crash.open('rb') as source:
            out.seek(1024**2)
            shutil.copyfileobj(source, out)
    with fixture.open('rb') as source:
        source.seek(1024**2)
        before = source.read(64 * 1024**2)
    if bool(struct.unpack_from('<I', before, 1024 + 96)[0] & 4) != dirty:
        raise ValueError('Unexpected recovery flag')
    stage_recovery(directory, (lab.HERE / 'Test-MountFlushFailure.ps1').read_text())
    rules = directory / 'flush-error.conf'
    rules.write_text('[inject-error]\nevent = "none"\niotype = "flush"\nerrno = "5"\nonce = "off"\n')
    original = lab.drive

    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original(path, fmt, id, slot, optical, boot)
        node = {'driver': 'blkdebug', 'node-name': 'fixture', 'config': str(rules),
                'image': {'driver': 'vpc', 'file': {'driver': 'file', 'filename': str(path)}}}
        return ['-blockdev', json.dumps(node), '-device',
                f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size=4096,logical_block_size=512,werror=report']

    lab.drive = drive
    outcome = []

    def boot():
        try:
            outcome.append(lab.boot('Mount', 'whpx', directory))
        except Exception as error:
            outcome.append(str(error))

    worker = threading.Thread(target=boot)
    worker.start()
    observation = None
    deadline = time.monotonic() + 600
    try:
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            serial = directory / 'mount-serial.log'
            if not serial.exists() or 'EXT4LAB FLUSH_REFUSAL' not in serial.read_text(errors='replace'):
                continue
            try:
                monitor = json.loads((directory / 'monitor.json').read_text())
                with lab.monitor(monitor['port']) as qmp:
                    observation = {'status': qmp('query-status'), 'blocks': qmp('query-block'),
                                   'statistics': qmp('query-blockstats')}
                (directory / 'qmp-flush.json').write_text(json.dumps(observation, indent=2))
            except (OSError, ValueError):
                continue
    finally:
        if worker.is_alive():
            monitor = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(monitor['port']) as qmp:
                qmp('quit')
        worker.join(timeout=30)
        lab.drive = original
    with fixture.open('rb') as source:
        source.seek(1024**2)
        after = source.read(64 * 1024**2)
    shutil.copyfile(fixture, directory / 'capture.vhd')
    report = {'dirty_input': dirty, 'driver_sha256': json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys'],
              'injection': 'persistent flush-only EIO active from boot, QEMU blkdebug, werror=report',
              'before_sha256': hashlib.sha256(before).hexdigest(), 'after_sha256': hashlib.sha256(after).hexdigest(),
              'changed_4k_blocks': [i for i in range(len(before)//4096) if before[i*4096:(i+1)*4096] != after[i*4096:(i+1)*4096]],
              'outcome': outcome}
    (directory / 'admission.json').write_text(json.dumps(report, indent=2))
    if outcome != [True] or not observation or worker.is_alive():
        raise RuntimeError(f'Failed to finish mount-time flush refusal: {outcome}')
    stats = [item['stats'] for item in observation['statistics'] if item.get('node-name') == 'fixture']
    if not stats or stats[0].get('failed_flush_operations', 0) < 1:
        raise ValueError('No actual failed fixture flush was observed')
    if stats[0].get('failed_wr_operations') or stats[0].get('failed_rd_operations'):
        raise ValueError('The fixture also failed a non-flush operation')
    serial = (directory / 'mount-serial.log').read_text(errors='replace')
    if 'EXT4LAB FLUSH_NO_LETTER_CONFIRMED' not in serial:
        raise ValueError('Missing post-refusal drive-letter check')
    # Recovery currently wraps a lower flush EIO in FILE_CORRUPT_ERROR. The
    # actual failed flush counters prove injection; require its recovery phase.
    phase = 'journal recovery' if dirty else 'journal session start'
    diagnostic = re.search(r'Native mount phase=' + phase + r' .*NTSTATUS=0xc000(?:0185|0032)[^\r\n]*', serial)
    if not diagnostic:
        raise ValueError('Missing native device I/O failure diagnostic')
    report.update(failed_flush_operations=stats[0]['failed_flush_operations'], no_drive_letter=True,
                  failed_write_operations=stats[0].get('failed_wr_operations', 0),
                  disk_write_bytes=stats[0].get('wr_bytes'), flush_operations=stats[0].get('flush_operations'),
                  native_diagnostic=diagnostic.group(0), guest_status=observation['status'], passed=True)
    (directory / 'admission.json').write_text(json.dumps(report, indent=2))
    print(f'{directory.name}: mount refused, {stats[0]["failed_flush_operations"]} failed flushes; changed {len(report["changed_4k_blocks"])} blocks.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--dirty', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Choose a fresh lowercase run name')
    run(lab.LAB / 'mount-flush-runs' / args.run_name, args.dirty)
