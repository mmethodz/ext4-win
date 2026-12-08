"""Run native write operations against a private ext4 VHD in an offline Windows guest."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import struct
import tempfile
import threading
import time

import qemu_lab as lab


def stage_media(directory, options, *, workload=None, extra_files=(), package_dir=None):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        payload = Path(tmp) / 'Ext4Lab'
        payload.mkdir()
        shutil.copytree(package_dir or lab.VM / 'package', payload / 'package', ignore=shutil.ignore_patterns('*.pdb'))
        (directory / 'package.json').write_text(json.dumps({
            name: hashlib.sha256((payload / 'package' / name).read_bytes()).hexdigest()
            for name in ('Ext2Fsd.sys', 'ext4ctl.exe', 'Ext2Fsd.inf', 'Ext2Fsd.cat')
        }, indent=2))
        for source in (lab.VM / 'python.zip', lab.VM / 'guest-signing.cer',
                       lab.HERE / 'Start-GuestTest.ps1', lab.HERE.parent / 'native_rw.py',
                       lab.HERE.parent / 'native_alias_access.py', lab.HERE.parent / 'native_alias_writes.py',
                       lab.HERE.parent / 'native_singlelink_cache.py',
                       lab.HERE.parent / 'native_sparse_reads.py',
                       lab.HERE.parent / 'read_fixture.py', lab.HERE.parent / 'native_geometry.py'):
            shutil.copyfile(source, payload / source.name)
        for source in extra_files:
            shutil.copyfile(source, payload / source.name)
        shutil.copyfile(workload or lab.HERE / 'Test-NativeWrite.ps1', payload / 'Test-MountedVolume.ps1')
        (payload / 'native-write-options.json').write_text(json.dumps(options))
        iso = Path(tmp) / 'updated.iso'
        import os
        env = os.environ.copy()
        env['PSModulePath'] = str(lab.PS.parent / 'Modules')
        subprocess.run([lab.PS, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                        lab.HERE / 'New-AnswerMedia.ps1', '-Destination', iso,
                        '-Payload', payload, '-CredentialFile', lab.ANSWER.with_suffix('.clixml')],
                       check=True, env=env)
        iso.replace(directory / 'updated.iso')


def power_cut_boot(directory, accelerator, stage):
    log = directory / f'{stage.lower()}-serial.log'
    start = log.stat().st_size if log.exists() else 0
    outcome = []
    def run():
        try:
            outcome.append(lab.boot(stage, accelerator, directory))
        except Exception as error:
            outcome.append(error)
    worker = threading.Thread(target=run)
    worker.start()
    deadline = time.monotonic() + 600
    cut = False
    while worker.is_alive() and time.monotonic() < deadline:
        time.sleep(1)
        if not log.exists():
            continue
        with log.open('rb') as stream:
            stream.seek(start)
            output = stream.read()
        if b'EXT4LAB POWER_CUT_READY' in output:
            state = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp:
                qmp('quit')
            cut = True
            break
    worker.join(timeout=30)
    if worker.is_alive():
        state = json.loads((directory / 'monitor.json').read_text())
        with lab.monitor(state['port']) as qmp:
            qmp('quit')
        worker.join(timeout=30)
        raise RuntimeError('Guest did not reach the acknowledged-write power cut; inspect its console')
    if not cut:
        raise RuntimeError(f'The guest stopped before the power cut: {outcome}')
    if not outcome or not isinstance(outcome[0], RuntimeError):
        raise RuntimeError(f'Unexpected power cut outcome: {outcome}')
    with (directory / 'fixture.vhd').open('rb') as fixture:
        fixture.seek(1024**2 + 1024 + 96)
        features, = struct.unpack('<I', fixture.read(4))
    if not features & 4:
        raise RuntimeError('The power cut left no ext4 recovery flag; the test would not exercise dirty mount recovery')
    shutil.copyfile(directory / 'fixture.vhd', directory / 'power-cut.vhd')
    print('Host cut guest power after acknowledged native writes, before dismount.', flush=True)


def bounded_boot(stage, accelerator, directory, *, on_started=None):
    outcome = []
    cancelling = threading.Event()
    guest = None

    def started(process):
        nonlocal guest
        guest = process
        if cancelling.is_set():
            raise RuntimeError('Guest launch was cancelled')
        on_started(process)

    def run():
        try:
            if on_started is None:
                result = lab.boot(stage, accelerator, directory)
            else:
                result = lab.boot(stage, accelerator, directory, on_started=started)
            outcome.append(result)
        except Exception as error:
            outcome.append(error)
    worker = threading.Thread(target=run)
    worker.start()
    try:
        worker.join(timeout=600)
        if worker.is_alive():
            state = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp:
                qmp('screendump', {'filename': str((directory / 'timeout-console.ppm').absolute())})
                qmp('quit')
            worker.join(timeout=30)
            raise RuntimeError(f'{stage} exceeded ten minutes; guest output is in {directory}')
    finally:
        if on_started is not None and worker.is_alive():
            # A caller may dispose its disks as soon as we return. Cancel this launch
            # and wait for its exact process, even if interruption preceded Popen.
            cancelling.set()
            if guest is not None and guest.poll() is None:
                guest.kill()
            worker.join()
    if isinstance(outcome[0], Exception):
        raise outcome[0]
    return outcome[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/ext4-native.vhd')
    parser.add_argument('--package-dir', type=Path, help='stage this signed package without replacing the shared package')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--mapped', action='store_true')
    parser.add_argument('--aliases', action='store_true')
    parser.add_argument('--power-cut', action='store_true', help='stop guest after successful fsyncs and verify mount-time recovery on next boot')
    parser.add_argument('--allocation', action='store_true')
    parser.add_argument('--rename', action='store_true')
    parser.add_argument('--truncate', action='store_true')
    parser.add_argument('--directory', action='store_true')
    parser.add_argument('--reserve', action='store_true')
    parser.add_argument('--unlink', action='store_true')
    parser.add_argument('--directory-growth', action='store_true')
    parser.add_argument('--unicode', action='store_true')
    parser.add_argument('--case-collisions', action='store_true')
    parser.add_argument('--permanent', action='store_true', help='verify automatic writable restore by Mount Manager after disk renumbering')
    parser.add_argument('--refresh-payload', action='store_true')
    parser.add_argument('--accel', choices=('whpx','tcg'), default='whpx')
    options = parser.parse_args()
    if options.rename and not options.allocation:
        parser.error('--rename requires --allocation')
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', options.run_name):
        parser.error('Use a lowercase run name containing letters, digits, underscores or hyphens')
    directory = lab.LAB / 'write-runs' / options.run_name
    directory.mkdir(parents=True, exist_ok=True)
    lock = directory / 'runner.lock'
    with lock.open('x') as stream:
        stream.write(str(__import__('os').getpid()))
    try:
        state = directory / 'stage.txt'
        configuration = directory / 'workload.json'
        expected = {'Full': options.full, 'Mapped': options.mapped, 'Aliases': options.aliases, 'PowerCut': options.power_cut, 'Allocation': options.allocation, 'Rename': options.rename, 'Truncate': options.truncate, 'Directory': options.directory, 'Reserve': options.reserve, 'Unlink': options.unlink, 'DirectoryGrowth': options.directory_growth}
        expected['Unicode'] = options.unicode
        expected['Cases'] = options.case_collisions
        if options.permanent:
            expected['Permanent'] = True
        if not state.exists():
            if (lab.LAB / 'stage.txt').read_text().strip() != 'Complete':
                raise ValueError('The initial Windows installation must have completed its read-only run')
            shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
            lab.prepare_disks(directory, options.fixture)
            configuration.write_text(json.dumps(expected))
            state.write_text('Mount')
        elif any(json.loads(configuration.read_text()).get(key, False) != value for key, value in expected.items()):
            raise ValueError('Keep the original workload options when resuming this run')
        stage = state.read_text().strip()
        if (options.refresh_payload or not (directory / 'updated.iso').is_file()) and stage != 'Complete':
            stage_media(directory, expected, package_dir=options.package_dir)
        while stage != 'Complete':
            if stage == 'PowerCut':
                power_cut_boot(directory, options.accel, 'Restore')
            elif not bounded_boot(stage, options.accel, directory):
                raise RuntimeError('Unexpected Windows reboot during the native write check')
            stage = {'Mount':'PowerCut' if options.power_cut else 'Restore', 'PowerCut':'Restore', 'Restore':'Complete'}[stage]
            state.write_text(stage)
        print(f'Windows write, restart verification and clean dismount passed. Linux verification input: {directory / "fixture.vhd"}')
    finally:
        lock.unlink()


if __name__ == '__main__':
    main()
