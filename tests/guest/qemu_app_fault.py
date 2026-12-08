"""Exercise native application acknowledgement failures with a private virtual disk."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time

import qemu_lab as lab
from qemu_active_journal import inode_layout


def stage(directory, expected, package=None):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        payload = Path(tmp) / 'Ext4Lab'; payload.mkdir()
        shutil.copytree(package or lab.VM / 'package', payload / 'package', ignore=shutil.ignore_patterns('*.pdb'))
        (directory / 'package-sha256.json').write_text(json.dumps({file.name:hashlib.sha256(file.read_bytes()).hexdigest()
            for file in (payload / 'package').iterdir() if file.is_file()},indent=2))
        for source in (lab.VM / 'python.zip', lab.VM / 'guest-signing.cer', lab.HERE / 'Start-GuestTest.ps1',
                       lab.HERE.parent / 'native_flush_fault.py'):
            shutil.copyfile(source, payload / source.name)
        shutil.copyfile(lab.HERE / 'Test-NativeFlushFault.ps1', payload / 'Test-MountedVolume.ps1')
        (payload / 'app-fault-options.json').write_text(json.dumps({'Expect': expected}))
        import os
        env = os.environ.copy(); env['PSModulePath'] = str(lab.PS.parent / 'Modules')
        iso = Path(tmp) / 'updated.iso'
        subprocess.run([lab.PS, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', lab.HERE / 'New-AnswerMedia.ps1',
                        '-Destination', iso, '-Payload', payload, '-CredentialFile', lab.ANSWER.with_suffix('.clixml')],
                       check=True, env=env)
        iso.replace(directory / 'updated.iso')


def run(name, injection, package=None, diagnostic_only=False):
    directory = lab.LAB / 'application-fault-runs' / name
    if directory.exists(): raise FileExistsError('Use a new private run directory')
    directory.mkdir(parents=True)
    lab.prepare_disks(directory)
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    layout = inode_layout(directory / 'fixture.vhd')
    rules = directory / 'app-error.conf'
    if injection == 'commit-write':
        sector = (1024**2 + layout['journal'][3] * layout['bytes']) // 512
        rules.write_text(f'[inject-error]\nevent = "none"\niotype = "write"\nsector = "{sector}"\nerrno = "5"\nonce = "off"\n')
    else:
        rules.write_text('[inject-error]\nevent = "none"\niotype = "flush"\nerrno = "5"\nonce = "off"\n')
    stage(directory, injection, package)
    original = lab.drive
    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture': return original(path, fmt, id, slot, optical, boot)
        base = {'driver':'vpc', 'node-name':'fixture-base', 'file':{'driver':'file','filename':str(path)}}
        if injection == 'commit-write':
            options = {'driver':'blkdebug', 'node-name':'fixture', 'config':str(rules),
                       'image':'fixture-base'}
        else:
            options = {'driver':'raw', 'node-name':'fixture', 'file':'fixture-base'}
        return ['-blockdev', json.dumps(base), '-blockdev', json.dumps(options), '-device',
                f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size=4096,logical_block_size=512,werror=report']
    lab.drive = drive
    outcome = []
    def boot():
        try: outcome.append(lab.boot('Mount','whpx',directory))
        except Exception as error: outcome.append(str(error))
    worker = threading.Thread(target=boot); worker.start()
    deadline = time.monotonic() + 720
    report = None
    flush_armed = False
    observation = None
    events = []
    try:
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            log = directory / 'mount-serial.log'
            if not log.exists(): continue
            output = log.read_text(errors='replace')
            if injection == 'journal-flush' and not flush_armed and 'APP_FAULT_ARM_FLUSH' in output:
                state = json.loads((directory / 'monitor.json').read_text())
                observation = lab.monitor(state['port'], events.append)
                qmp = observation.__enter__()
                try:
                    # Attach a flush-only error filter after successful mount and
                    # initial file flush. The underlying private VHD stays open.
                    qmp('stop')
                    qmp('blockdev-add', {'driver':'blkdebug', 'node-name':'fault-barrier',
                                         'config':str(rules), 'image':'fixture-base'})
                    qmp('blockdev-reopen', {'options':[
                        {'driver':'raw','node-name':'fixture','file':'fault-barrier'}]})
                    graph = qmp('query-named-block-nodes', {'flat':True})
                    (directory / 'flush-arm.json').write_text(json.dumps(graph, indent=2))
                    qmp('cont')
                except BaseException:
                    observation.__exit__(None, None, None)
                    observation = None
                    raise
                flush_armed = True
            if observation:
                try:
                    stats = qmp('query-blockstats')
                    (directory / 'flush-stats.json').write_text(json.dumps(stats, indent=2))
                except (ConnectionError, ValueError):
                    break
            if 'EXT4LAB APP_FAULT_READY' in output:
                rows = [line.partition('APP_FAULT_REPORT ')[2] for line in output.splitlines() if 'APP_FAULT_REPORT ' in line]
                report = json.loads(rows[-1])
                break
            if diagnostic_only and 'APP_FAULT_DIAGNOSTIC_REPORT ' in output:
                rows = [line.partition('APP_FAULT_DIAGNOSTIC_REPORT ')[2] for line in output.splitlines()
                        if 'APP_FAULT_DIAGNOSTIC_REPORT ' in line]
                report = json.loads(rows[-1])
                report['diagnostic_only'] = True
                break
    finally:
        if observation:
            (directory / 'flush-events.json').write_text(json.dumps(events, indent=2))
            with contextlib.suppress(ConnectionError):
                observation.__exit__(None, None, None)
        if worker.is_alive():
            state = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp:
                (directory / 'qmp-block-state.json').write_text(json.dumps(qmp('query-block'),indent=2))
                qmp('quit')
        worker.join(timeout=30)
        lab.drive = original
    if worker.is_alive() or not report:
        raise RuntimeError(f'The guest did not verify application error propagation: {outcome}')
    if injection == 'journal-flush' and not flush_armed:
        raise RuntimeError('The fixture flush-error filter was never activated')
    if injection == 'journal-flush':
        nodes = json.loads((directory / 'flush-stats.json').read_text())
        stats = next(row['stats'] for row in nodes if row.get('node-name') == 'fixture')
        if not diagnostic_only and (not stats['failed_flush_operations'] or stats['failed_wr_operations']):
            raise RuntimeError('Expected an actual failed device flush and no failed disk writes')
        report['device_flush_failures'] = stats['failed_flush_operations']
        report['device_write_failures'] = stats['failed_wr_operations']
    report.update(injection=injection, error_delivery='persistent EIO; QEMU reports error to guest')
    report['package_sha256'] = json.loads((directory / 'package-sha256.json').read_text())
    (directory / 'application-report.json').write_text(json.dumps(report,indent=2))
    shutil.copyfile(directory / 'fixture.vhd',directory / 'failed-application.vhd')
    print(json.dumps(report),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name',required=True)
    parser.add_argument('--inject',choices=('commit-write','journal-flush'),required=True)
    parser.add_argument('--package-dir', type=Path, help='Stage this preserved lab package without replacing the shared package')
    parser.add_argument('--diagnostic-only', action='store_true', help='Capture unexpected-ack diagnostics; does not certify durability')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}',args.run_name): parser.error('Use a lowercase lab run name')
    run(args.run_name,args.inject,args.package_dir,args.diagnostic_only)
