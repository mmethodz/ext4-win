"""Format only a generated private GPT partition in Windows, with stock Linux oracles."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import struct
import stat
import sys
import uuid
import zlib

import qemu_lab as lab
from qemu_write_lab import bounded_boot, power_cut_boot, stage_media
from lab_artifacts import dispose_run_images, run_guest_stopped, stop_owned_guest, validate_run_directory

OFFSET = 1024**2
LENGTH = 64 * 1024**2
OWNED_IMAGES = ('fixture.vhd', 'before.vhd', 'driver-test.qcow2', 'spacer.raw',
                'uefi-vars.fd', 'updated.iso', 'windows-clean.vhd', 'after-format.qcow2',
                'power-cut.vhd', 'power-cut-system.qcow2')


def checked_record(directory, name):
    path = directory / name
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise ValueError(f'The run record must be an ordinary owned file: {name}')
    return path


def enroll_images(directory):
    """Record output ownership before creation, refusing pre-existing image adoption."""
    validate_run_directory(directory)
    manifest = checked_record(directory, 'owned-images.json')
    if manifest.exists():
        if manifest.is_symlink() or getattr(manifest.lstat(), 'st_file_attributes', 0) & 0x400:
            raise ValueError('The image ownership manifest is a reparse point')
        record = json.loads(manifest.read_text())
        if record != {'version': 1, 'names': list(OWNED_IMAGES)}:
            raise ValueError('The run has an incompatible image ownership manifest')
    else:
        if any((directory / name).exists() or (directory / name).is_symlink() for name in OWNED_IMAGES):
            raise ValueError('Existing images have no ownership record; use a fresh run name or the workspace cleanup tool')
        with manifest.open('x') as stream:
            json.dump({'version': 1, 'names': list(OWNED_IMAGES)}, stream, indent=2)


def finish_started_guests(directory, children):
    """Use actual Popen handles, including a launch that never wrote monitor.json."""
    for child in children:
        if child.poll() is not None:
            continue
        try:
            stopped = stop_owned_guest(directory, ('driver-test.qcow2', 'fixture.vhd'))
        except (OSError, ValueError):
            stopped = False
        if not stopped and child.poll() is None:
            child.terminate()  # The exact process returned by this invocation's launch callback.
        try:
            child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            return False
    return all(child.poll() is not None for child in children)


def outside_digest(vhd, *, footer=True):
    value = hashlib.sha256()
    with vhd.open('rb') as stream:
        value.update(stream.read(OFFSET))
        stream.seek(OFFSET + LENGTH)
        value.update(stream.read() if footer else stream.read(69632000 - OFFSET - LENGTH))
    return value.hexdigest()


def gpt_type(data, selected_type):
    for header_offset in (512, 69632000 - 512):
        header_size = struct.unpack_from('<I', data, header_offset + 12)[0]
        entries_lba, count, entry_size = struct.unpack_from('<QII', data, header_offset + 72)
        start, length = entries_lba * 512, count * entry_size
        data[start:start + 16] = uuid.UUID(selected_type).bytes_le
        struct.pack_into('<I', data, header_offset + 88, zlib.crc32(data[start:start + length]) & 0xffffffff)
        struct.pack_into('<I', data, header_offset + 16, 0)
        struct.pack_into('<I', data, header_offset + 16,
                         zlib.crc32(data[header_offset:header_offset + header_size]) & 0xffffffff)


def assert_outside(directory, stage):
    expected = (directory / 'outside.sha256').read_text().strip()
    actual = outside_digest(directory / 'fixture.vhd')
    if actual != expected:
        raise ValueError(f'{stage} changed GPT, neighboring bytes or the fixed VHD footer')
    with (directory / 'outside-checks.jsonl').open('a') as log:
        log.write(json.dumps({'stage': stage, 'sha256': actual, 'unchanged': True}) + '\n')
    print(f'{stage}: GPT and all bytes outside the target partition unchanged.', flush=True)


def prepare(directory, noncanonical=False):
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory)
    # Reuse only GPT geometry and the fixed VHD wrapper. No Linux filesystem remains.
    pattern = (b'WINDOWS-FORMAT-TEST-UNFORMATTED\x00' * 32768)[:1024**2]
    pattern = (pattern * (1024**2 // len(pattern) + 1))[:1024**2]
    with (directory / 'fixture.vhd').open('r+b') as disk:
        disk.seek(OFFSET)
        for _ in range(64):
            disk.write(pattern)
    data = bytearray((directory / 'fixture.vhd').read_bytes())
    if not noncanonical:
        backup = 69632000 - 512
        last_usable = struct.unpack_from('<Q', data, backup + 72)[0] - 1
        for header_offset in (512, backup):
            struct.pack_into('<QQ', data, header_offset + 40, 34, last_usable)
    gpt_type(data, 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7')
    (directory / 'fixture.vhd').write_bytes(data)
    digest = lab.fixture_digest(directory / 'fixture.vhd').hex()
    (directory / 'fixture.sha256').write_text(digest)
    (directory / 'blank-partition.sha256').write_text(digest)
    (directory / 'pre-format-outside.sha256').write_text(outside_digest(directory / 'fixture.vhd', footer=False))
    # The sole permitted GPT change is the selected partition's type plus the two CRCs.
    if not noncanonical:
        gpt_type(data, '0fc63daf-8483-4772-8e79-3d69d8477de4')
    expected_outside = hashlib.sha256(data[:OFFSET] + data[OFFSET + LENGTH:]).hexdigest()
    (directory / 'outside.sha256').write_text(expected_outside)
    shutil.copyfile(directory / 'fixture.vhd', directory / 'before.vhd')


def stage(directory, mode, physical, clean_only, expected_hash):
    pinned_vm = directory / 'pinned-vm'
    if not pinned_vm.exists():
        pinned_vm.mkdir()
        shutil.copytree(lab.VM / 'package', pinned_vm / 'package', ignore=shutil.ignore_patterns('*.pdb'))
        for name in ('python.zip', 'guest-signing.cer'):
            shutil.copyfile(lab.VM / name, pinned_vm / name)
    original_vm = lab.VM
    lab.VM = pinned_vm
    try:
        stage_media(directory, {'Mode': mode, 'Physical': physical, 'CleanOnly': clean_only},
                    workload=lab.HERE / 'Test-NativeFormat.ps1', extra_files=(lab.HERE.parent / 'native_format.py',))
    finally:
        lab.VM = original_vm
    package = json.loads((directory / 'package.json').read_text())
    pinned = directory / 'format-package.json'
    if pinned.exists() and json.loads(pinned.read_text()) != package:
        raise ValueError('The signed formatter/driver package changed between round trips')
    if expected_hash and package['Ext2Fsd.sys'] != expected_hash:
        raise ValueError('The staged driver does not match the requested signed package')
    if not pinned.exists():
        pinned.write_text(json.dumps(package, indent=2))


def linux_path(path):
    path = path.resolve()
    if not path.drive or len(path.drive) != 2:
        raise ValueError('Linux verification expects a local Windows workspace path')
    return '/mnt/' + path.drive[0].lower() + path.as_posix()[2:]


def linux_oracle(directory, phase, physical, clean_only):
    command = ['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'unshare', '--mount', '--propagation',
               'private', 'python3', linux_path(lab.HERE.parent / 'native_format.py'), 'linux',
               linux_path(directory / 'fixture.vhd'), '--phase', phase, '--physical', str(physical)]
    if phase != 'final':
        command.append('--write-back')
    if clean_only:
        command.append('--clean-only')
    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace')
    output = result.stdout + result.stderr
    (directory / f'linux-{phase}.log').write_text(output, encoding='utf-8')
    print(output, end='', flush=True)
    if result.returncode or f'FORMAT_LINUX_{phase.upper()}_OK' not in output:
        raise ValueError(f'The independent Linux {phase} oracle failed with {result.returncode}')


def run(options):
    if options.prepare_only and not options.keep_images:
        raise ValueError('--prepare-only requires --keep-images for an explicit handoff')
    directory = lab.LAB / 'format-runs' / options.run_name
    directory.parent.mkdir(parents=True, exist_ok=True)
    validate_run_directory(directory.parent)
    directory.mkdir(parents=True, exist_ok=True)
    validate_run_directory(directory)
    lock = directory / 'runner.lock'
    with lock.open('x') as stream:
        stream.write(str(os.getpid()))
    original_drive = lab.drive
    def drive(path, fmt, id, slot, optical=False, boot=None):
        result = original_drive(path, fmt, id, slot, optical, boot)
        if id == 'fixture':
            result = [part.replace('physical_block_size=4096',
                                   f'physical_block_size={options.physical_sector_size}') for part in result]
        return result
    lab.drive = drive
    enrolled = False
    guest_requested = False
    children = []
    untracked_launch = False
    untracked_monitor = None
    failure = None
    def on_started(child):
        nonlocal guest_requested
        guest_requested = True
        children.append(child)
    try:
        state = checked_record(directory, 'stage.txt')
        previous_cleanup = checked_record(directory, 'image-cleanup.json')
        if previous_cleanup.exists():
            previous = json.loads(previous_cleanup.read_text())
            if previous.get('policy') == 'dispose' and not (state.exists() and state.read_text().strip() == 'Complete'):
                raise ValueError('This run discarded its images; use a fresh run name. --keep-images is required for diagnostic retention or resuming a failed run.')
        configuration = checked_record(directory, 'configuration.json')
        expected = {'physical_sector_size': options.physical_sector_size, 'clean_only': options.clean_only,
                    'refuse_noncanonical': options.refuse_noncanonical,
                    'driver_sha256': options.driver_sha256}
        if state.exists() and json.loads(configuration.read_text()) != expected:
            raise ValueError('Keep the original format geometry, workload and signed package pin on resume')
        if not state.exists() and (configuration.exists() or any((directory / name).exists() for name in OWNED_IMAGES)):
            raise ValueError('An incomplete preparation already owns files here; use a fresh run name')
        enroll_images(directory)
        enrolled = True
        if not state.exists():
            prepare(directory, options.refuse_noncanonical)
            with configuration.open('x') as stream:
                json.dump(expected, stream, indent=2)
            with state.open('x') as stream:
                stream.write('Format')
        if options.prepare_only:
            print(f'Prepared private blank GPT fixture: {directory / "fixture.vhd"}')
            return
        current = state.read_text().strip()
        if current == 'Format':
            stage(directory, 'RefuseNoncanonical' if options.refuse_noncanonical else 'Format',
                  options.physical_sector_size, options.clean_only, options.driver_sha256)
            bounded_boot('Mount', options.accel, directory, on_started=on_started)
            output = (directory / 'mount-serial.log').read_text(errors='replace')
            if options.refuse_noncanonical:
                if 'FORMAT_NONCANONICAL_REFUSAL_OK' not in output:
                    raise ValueError('The valid noncanonical GPT target was not explicitly refused')
                if lab.fixture_digest(directory / 'fixture.vhd').hex() != (directory / 'blank-partition.sha256').read_text().strip():
                    raise ValueError('The refused valid-noncanonical GPT target data changed')
                assert_outside(directory, 'Valid noncanonical GPT refused without mutation')
                state.write_text('Complete')
                print('Valid noncanonical GPT refusal passed; all disk bytes unchanged.', flush=True)
                return
            found = re.findall(r'FORMAT_REFUSAL_PARTITION_SHA256 ([0-9a-f]{64})', output)
            if found != [(directory / 'blank-partition.sha256').read_text().strip()]:
                raise ValueError('Refusal checks lack proof that all target partition bytes stayed unchanged')
            if 'FORMAT_WINDOWS_FORMAT_OK' not in output:
                raise ValueError('The Windows formatter/workload did not acknowledge completion')
            preformat = re.findall(r'FORMAT_PREFORMAT_OUTSIDE_SHA256 ([0-9a-f]{64})', output)
            if preformat != [(directory / 'pre-format-outside.sha256').read_text().strip()]:
                raise ValueError('Windows NTFS setup changed bytes outside the selected partition before formatting')
            assert_outside(directory, 'Windows format and refusal checks')
            shutil.copyfile(directory / 'fixture.vhd', directory / 'windows-clean.vhd')
            shutil.copyfile(directory / 'driver-test.qcow2', directory / 'after-format.qcow2')
            state.write_text('LinuxClean')
            current = 'LinuxClean'
        if current == 'LinuxClean':
            linux_oracle(directory, 'clean', options.physical_sector_size, options.clean_only)
            assert_outside(directory, 'Linux clean write round trip')
            current = 'Return' if options.clean_only else 'DirtyCut'
            state.write_text(current)
        if current == 'DirtyCut':
            stage(directory, 'DirtyCut', options.physical_sector_size, False, options.driver_sha256)
            guest_requested = True
            monitor = checked_record(directory, 'monitor.json')
            untracked_monitor = monitor.read_bytes() if monitor.exists() else None
            untracked_launch = True
            power_cut_boot(directory, options.accel, 'Restore')
            untracked_launch = False  # The power-cut helper positively waited for guest exit.
            assert_outside(directory, 'Acknowledged Windows write power cut')
            state.write_text('LinuxDirty')
            current = 'LinuxDirty'
        if current == 'LinuxDirty':
            linux_oracle(directory, 'dirty', options.physical_sector_size, False)
            assert_outside(directory, 'Linux recovery and write round trip')
            # This saved installed overlay still has the startup task and Restore phase.
            # Restore only this generated run-local file, retaining the formatter installation.
            shutil.copyfile(directory / 'driver-test.qcow2', directory / 'power-cut-system.qcow2')
            shutil.copyfile(directory / 'after-format.qcow2', directory / 'driver-test.qcow2')
            state.write_text('Return')
            current = 'Return'
        if current == 'Return':
            stage(directory, 'Return', options.physical_sector_size, options.clean_only, options.driver_sha256)
            bounded_boot('Restore', options.accel, directory, on_started=on_started)
            assert_outside(directory, 'Windows read of Linux writes and clean dismount')
            state.write_text('LinuxFinal')
            current = 'LinuxFinal'
        if current == 'LinuxFinal':
            linux_oracle(directory, 'final', options.physical_sector_size, options.clean_only)
            assert_outside(directory, 'Final strict Linux handoff')
            state.write_text('Complete')
        print(f'Windows-native format and Linux round trips passed: {directory}', flush=True)
    except BaseException as error:
        failure = error
        raise
    finally:
        lab.drive = original_drive
        try:
            if enrolled:
                if untracked_launch:
                    monitor = checked_record(directory, 'monitor.json')
                    changed = monitor.exists() and monitor.read_bytes() != untracked_monitor
                    stopped = changed and stop_owned_guest(directory, ('driver-test.qcow2', 'fixture.vhd'))
                elif children:
                    stopped = finish_started_guests(directory, children)
                else:
                    stopped = run_guest_stopped(directory, never_started=not guest_requested)
                last_stage = state.read_text().strip() if state.exists() else 'Preparing'
                if not stopped:
                    report = dispose_run_images(directory, OWNED_IMAGES, keep_images=True)
                    report.update(policy='retained-unconfirmed-shutdown', last_stage=last_stage,
                                  error='Guest shutdown could not be positively confirmed; no images were removed.')
                    checked_record(directory, 'image-cleanup.json').write_text(json.dumps(report, indent=2))
                    raise RuntimeError(report['error'])
                report = dispose_run_images(directory, OWNED_IMAGES, keep_images=options.keep_images)
                report.update(last_stage=last_stage, outcome='failed' if failure else
                              'completed' if last_stage == 'Complete' else 'prepared',
                              resumable=bool(options.keep_images and last_stage != 'Complete'))
                if failure:
                    report['failure'] = str(failure)
                checked_record(directory, 'image-cleanup.json').write_text(json.dumps(report, indent=2))
                print(f"Image lifecycle: {report['policy']}, {report['deleted_count']} removed, "
                      f"{report['remaining_count']} remaining; logs and manifests retained.", flush=True)
        except BaseException as cleanup_error:
            if failure is None:
                raise
            failure.add_note(f'Image cleanup also failed: {cleanup_error}')
            print(f'Image cleanup also failed: {cleanup_error}', file=sys.stderr, flush=True)
        finally:
            lock.unlink()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--physical-sector-size', type=int, choices=[512, 4096], default=512)
    parser.add_argument('--clean-only', action='store_true', help='omit the second Windows power cut/recovery round trip')
    parser.add_argument('--refuse-noncanonical', action='store_true', help='require refusal of valid FirstUsable2048 GPT before formatting')
    parser.add_argument('--prepare-only', action='store_true', help='create only the private blank fixture without staging or booting')
    parser.add_argument('--keep-images', action='store_true', help='explicitly retain run-owned images for diagnosis or handoff; otherwise dispose after completion or terminal failure')
    parser.add_argument('--driver-sha256', help='require this exact signed driver in every staged payload')
    parser.add_argument('--accel', choices=['whpx', 'tcg'], default='whpx')
    options = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', options.run_name):
        parser.error('Choose a short lowercase run name')
    if options.driver_sha256 and not re.fullmatch(r'[0-9a-f]{64}', options.driver_sha256):
        parser.error('Use a complete lowercase SHA-256 driver hash')
    if options.prepare_only and not options.keep_images:
        parser.error('--prepare-only requires --keep-images to explicitly retain images for handoff')
    run(options)
