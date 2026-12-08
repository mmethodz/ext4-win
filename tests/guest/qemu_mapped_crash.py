"""Cut guest power after real mapped FlushView/FlushFile acknowledgements."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LAB = ROOT / 'build/vm/standalone'


def stage_media(directory):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        payload = Path(tmp) / 'Ext4Lab'
        payload.mkdir()
        shutil.copytree(lab.VM / 'package', payload / 'package', ignore=shutil.ignore_patterns('*.pdb'))
        sources = [lab.VM / 'python.zip', lab.VM / 'guest-signing.cer', lab.HERE / 'Start-GuestTest.ps1',
                   lab.HERE / 'Test-NativeWrite.ps1']
        sources += [lab.HERE.parent / name for name in ('native_rw.py', 'native_alias_access.py',
                    'native_sparse_reads.py', 'read_fixture.py', 'native_geometry.py', 'native_mapped_fault.py')]
        for source in sources:
            shutil.copyfile(source, payload / source.name)
        shutil.copyfile(lab.HERE / 'Test-MappedCrash.ps1', payload / 'Test-MountedVolume.ps1')
        (payload / 'native-write-options.json').write_text(json.dumps({'PowerCut': True}))
        iso = Path(tmp) / 'updated.iso'
        env = os.environ.copy()
        env['PSModulePath'] = str(lab.PS.parent / 'Modules')
        subprocess.run([lab.PS, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                        lab.HERE / 'New-AnswerMedia.ps1', '-Destination', iso, '-Payload', payload,
                        '-CredentialFile', lab.ANSWER.with_suffix('.clixml')], env=env, check=True)
        iso.replace(directory / 'updated.iso')
        return hashlib.sha256((payload / 'package/Ext2Fsd.sys').read_bytes()).hexdigest()


def record(directory, fixture):
    global lab
    import qemu_lab as lab
    from qemu_write_lab import bounded_boot
    if (lab.LAB / 'stage.txt').read_text().strip() != 'Complete':
        raise ValueError('The initial Windows installation must have completed its read-only run')
    directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, fixture)
    shutil.copyfile(directory / 'fixture.vhd', directory / 'before.vhd')
    signature = stage_media(directory)
    if not bounded_boot('Mount', 'whpx', directory):
        raise RuntimeError('The disposable Windows guest did not complete package installation')

    original = lab.drive
    log = directory / 'block-writes.bin'
    log.touch(exist_ok=False)

    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original(path, fmt, id, slot, optical, boot)
        node = {'node-name': 'fixture', 'driver': 'blklogwrites',
                'file': {'driver': 'vpc', 'file': {'driver': 'file', 'filename': str(path)}},
                'log': {'driver': 'file', 'filename': str(log)}, 'log-sector-size': 512}
        return ['-blockdev', json.dumps(node), '-device',
                f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size=4096,logical_block_size=512']

    outcome = []
    def boot():
        try:
            outcome.append(lab.boot('Restore', 'whpx', directory))
        except Exception as error:
            outcome.append(str(error))

    lab.drive = drive
    worker = threading.Thread(target=boot)
    worker.start()
    ack = False
    try:
        deadline = time.monotonic() + 600
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            serial = directory / 'restore-serial.log'
            if not serial.exists() or b'EXT4LAB MMAP_FLUSH_ACK' not in serial.read_bytes():
                continue
            state = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp:
                qmp('stop')
                status = qmp('query-status')
                if status['status'] != 'paused':
                    raise RuntimeError('Could not freeze the acknowledged guest before terminating it')
                # Windows os.kill(SIGTERM) uses TerminateProcess. The live QMP
                # connection identifies this private guest, with no guest shutdown.
                os.kill(state['pid'], signal.SIGTERM)
            ack = True
            break
    finally:
        if worker.is_alive() and not ack:
            state = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp:
                qmp('quit')
        worker.join(timeout=30)
        lab.drive = original
    if not ack or worker.is_alive():
        raise RuntimeError(f'The guest did not reach the mapped acknowledgement: {outcome}')
    with (directory / 'fixture.vhd').open('rb') as image:
        image.seek(1024**2 + 1024 + 96)
        flags, = struct.unpack('<I', image.read(4))
    if not flags & 4:
        raise ValueError('The live mapped crash fixture did not require journal recovery')
    evidence = {'driver_sha256': signature,
                'ack': 'FlushViewOfFile then FlushFileBuffers, mappings and handles live',
                'power_cut': 'QMP stop followed by host TerminateProcess', 'outcome': outcome}
    (directory / 'acknowledgement.json').write_text(json.dumps(evidence, indent=2))
    print(f'Cut guest power after mapped acknowledgements. Linux input {directory / "fixture.vhd"}')


def verify(directory):
    from sys import path
    path.insert(0, str(HERE.parent))
    from check_write_trace import read_log
    from native_mapped_fault import EXPECTED
    events = list(read_log(directory / 'block-writes.bin'))
    flushes = sum(event[2] == 1 for event in events)
    if not flushes:
        raise ValueError('The mapped workload recorded no lower-device flush')
    with tempfile.TemporaryDirectory() as tmp:
        image, mounted = Path(tmp) / 'partition.raw', Path(tmp) / 'mounted'
        with (directory / 'fixture.vhd').open('rb') as source, image.open('xb') as destination:
            source.seek(1024**2)
            destination.write(source.read(64 * 1024**2))
        mounted.mkdir()
        subprocess.run(['mount', '-t', 'ext4', '-o', 'loop,rw,noexec,nodev,nosuid', image, mounted], check=True)
        try:
            if (mounted / 'group.txt').read_bytes() != EXPECTED:
                raise ValueError('Linux missed the acknowledged mapped bytes')
            info = (mounted / 'group.txt').stat()
            if (info.st_uid, info.st_gid, info.st_mode & 0o777) != (2000, 1000, 0o640):
                raise ValueError('The mapped write changed Linux ownership or permissions')
            with (mounted / 'linux-after-mapped-crash').open('xb') as stream:
                stream.write(b'Linux recovered the native mapped write\n')
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            subprocess.run(['umount', mounted], check=True)
        subprocess.run(['e2fsck', '-fn', image], check=True)
    (directory / 'linux-verification.json').write_text(json.dumps({
        'mapped_bytes_hex': EXPECTED.hex(), 'owner': 2000, 'group': 1000, 'mode': '0640',
        'block_events': len(events), 'device_flushes': flushes,
        'stock_kernel_recovery': True, 'linux_write_fsync_unmount': True, 'e2fsck_fn': 'clean'}, indent=2))
    print(f'Linux kernel recovered acknowledged mapped bytes, wrote and unmounted cleanly; {len(events)} lower-device events.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('record', 'verify'))
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', type=Path, default=ROOT / 'build/tests/ext4-native.vhd')
    options = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', options.run_name):
        parser.error('Choose a lowercase run name')
    folder = LAB / 'mapped-crashes' / options.run_name
    if options.step == 'record':
        record(folder, options.fixture)
    else:
        verify(folder)
