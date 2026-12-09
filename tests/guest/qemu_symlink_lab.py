"""Disposable Windows guest for symlink navigation and same-signer upgrade.

This module owns its base/overlays/media. It never installs a host driver or
opens a physical disk. The generated fixture is the only filesystem input.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

import qemu_lab as lab
from qemu_write_lab import bounded_boot
from lab_artifacts import (
    dispose_run_images,
    stop_owned_guest,
    validate_run_directory,
    run_guest_stopped,
)
from image_lifecycle import fresh_image_run

BASE = lab.LAB / 'symlink-base-v1'
OWNED = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')
BASE_IMAGES = ('system.qcow2', 'answer.iso', 'uefi-vars.fd')


def owned_base():
    """Recognize our fresh ownership record or the original ready receipt."""
    if BASE.absolute() != (lab.LAB / 'symlink-base-v1').absolute():
        raise ValueError('Unexpected symlink base ownership path')
    validate_run_directory(BASE)
    for name in ('base-owner.json', 'ready.json'):
        path = BASE / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & 0x400
        ):
            raise ValueError('Base ownership receipt must be a plain file')
        record = json.loads(path.read_text())
        if name == 'base-owner.json':
            if record == dict(schema=1, producer='qemu_symlink_lab'):
                return
        elif (
            record.get('result') == 'ready'
            and record.get('bootstrap_only') is True
            and record.get('redundant_general_readonly_suite_run') is False
            and isinstance(record.get('evaluation_media_sha256'), str)
            and len(record['evaluation_media_sha256']) == 64
            and all(char in '0123456789abcdef' for char in record['evaluation_media_sha256'])
        ):
            return
    raise ValueError('The base has no recognized symlink-lab ownership receipt')


def base_image_inventory():
    """Refuse unknown images or linked entries before archiving old logs."""
    pending = [BASE]
    images = []
    while pending:
        directory = pending.pop()
        validate_run_directory(directory)
        for path in directory.iterdir():
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise ValueError('Base cleanup refuses linked entries')
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif path.suffix.lower() in ('.raw', '.vhd', '.vhdx', '.vmdk', '.qcow2', '.iso', '.img', '.fd'):
                if path.parent != BASE or path.name not in BASE_IMAGES:
                    raise ValueError('Base cleanup found an image it does not own')
                images.append(path.name)
    return images


def base_guest_stopped():
    never_started = False
    failed = BASE / 'failed-setup-cleanup.json'
    if not (BASE / 'monitor.json').exists() and failed.is_file():
        receipt = json.loads(failed.read_text())
        never_started = (
            receipt.get('producer') == 'qemu_symlink_lab'
            and receipt.get('guest_stopped') is True
            and receipt.get('never_started') is True
            and not base_image_inventory()
        )
    return run_guest_stopped(BASE, never_started=never_started)


def dispose_installation_media(media, identity):
    """Only this provisioning invocation may retire its validated installer."""
    try:
        info = media.lstat()
    except FileNotFoundError:
        return dict(installation_iso_policy='already-absent')
    current = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    if current != identity or not stat.S_ISREG(info.st_mode):
        return dict(installation_iso_policy='retain-replaced-media')
    media.unlink()
    return dict(
        installation_iso_policy='disposed-owned-media',
        installation_iso_bytes=info.st_size,
    )


def configure_base():
    lab.SYS = BASE / 'system.qcow2'
    lab.ANSWER = BASE / 'answer.iso'
    lab.FIRMWARE = BASE / 'uefi-vars.fd'


def answer(destination, payload, credential=None):
    env = os.environ.copy()
    env['PSModulePath'] = str(lab.PS.parent / 'Modules')
    subprocess.run(
        [
            lab.PS, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
            lab.HERE / 'New-AnswerMedia.ps1', '-Destination', destination,
            '-Payload', payload, *(['-CredentialFile', credential] if credential else []),
        ],
        check=True,
        env=env,
    )


def provision():
    configure_base()
    stop = time.monotonic() + 5400
    while not lab.MEDIA.is_file():
        if time.monotonic() > stop:
            raise TimeoutError('Authorized evaluation media did not complete')
        time.sleep(2)
    expected = (lab.VM / 'media.sha256').read_text().strip().lower()
    with lab.MEDIA.open('rb') as current:
        if hashlib.file_digest(current, 'sha256').hexdigest() != expected:
            raise ValueError('Microsoft evaluation media differs from pinned SHA256')
        info = os.fstat(current.fileno())
        media_identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    media = lab.MEDIA
    BASE.mkdir(parents=True, exist_ok=False)
    (BASE / 'base-owner.json').write_text(json.dumps(dict(schema=1, producer='qemu_symlink_lab')))
    lock = BASE / 'runner.lock'
    with lock.open('x') as owner:
        owner.write(str(os.getpid()))
    guests, ready = [], False
    try:
        with tempfile.TemporaryDirectory(prefix='bootstrap-', dir=BASE) as temp:
            payload = Path(temp) / 'Ext4Lab'
            payload.mkdir()
            for source in (lab.HERE / 'Start-GuestTest.ps1', lab.VM / 'python.zip'):
                shutil.copyfile(source, payload / source.name)
            (payload / 'Test-MountedVolume.ps1').write_text("throw 'The symlink test payload has not been staged.'\n")
            answer(lab.ANSWER, payload)
        subprocess.run([lab.QEMU / 'qemu-img.exe', 'create', '-f', 'qcow2', lab.SYS, '48G'], check=True)
        shutil.copyfile(lab.QEMU / 'share/edk2-i386-vars.fd', lab.FIRMWARE)
        for attempt in range(8):
            print(f'Isolated symlink Windows setup boot {attempt + 1}', flush=True)
            if bounded_boot('Setup', 'whpx', BASE, on_started=guests.append):
                ready = True
                (BASE / 'ready.json').write_text(json.dumps(
                    dict(
                        result='ready',
                        evaluation_media_sha256=expected,
                        bootstrap_only=True,
                        redundant_general_readonly_suite_run=False,
                    ),
                    indent=2,
                ))
                break
        if not ready:
            raise RuntimeError('Windows setup exceeded eight boots')
    finally:
        stopped = all(process.poll() is not None for process in guests)
        if not stopped:
            stopped = stop_owned_guest(BASE, ('system.qcow2',))
        if stopped:
            if not ready:
                cleanup = dispose_run_images(BASE, BASE_IMAGES)
                cleanup.update(dispose_installation_media(media, media_identity))
                cleanup.update(
                    producer='qemu_symlink_lab',
                    guest_stopped=True,
                    never_started=not guests,
                )
                (BASE / 'failed-setup-cleanup.json').write_text(json.dumps(cleanup, indent=2))
            else:
                cleanup = dispose_run_images(BASE, ('answer.iso',))
                cleanup.update(dispose_installation_media(media, media_identity))
                (BASE / 'install-media-cleanup.json').write_text(json.dumps(cleanup, indent=2))
            lock.unlink()
        else:
            (BASE / 'shutdown-uncertain.json').write_text('{"guest_stopped":false,"images_retained":true}')


def stage(directory, package, old, manifest, mode):
    with tempfile.TemporaryDirectory(prefix='payload-', dir=directory) as temp:
        payload = Path(temp) / 'Ext4Lab'
        payload.mkdir()
        names = ('Ext2Fsd.sys', 'Ext2Fsd.inf', 'Ext2Fsd.cat', 'ext4ctl.exe', 'Install-Ext4.ps1')
        for source, label in ((package, 'package'), (old, 'old-package')):
            target = payload / label
            target.mkdir()
            for name in names:
                shutil.copyfile(source / name, target / name)
        shutil.copyfile(old / 'guest-signing.cer', payload / 'old-package/guest-signing.cer')
        for source in (
            lab.HERE / 'Start-GuestTest.ps1',
            lab.VM / 'python.zip',
            lab.HERE.parent / 'native_symlinks.py',
            lab.HERE.parent / 'native_lab_replay.py',
        ):
            shutil.copyfile(source, payload / source.name)
        shutil.copyfile(lab.HERE / 'Test-SymlinkVolume.ps1', payload / 'Test-MountedVolume.ps1')
        shutil.copyfile(manifest, payload / 'symlink-manifest.json')
        hashes = {}
        for prefix in ('package', 'old-package'):
            hashes[prefix] = {
                name: hashlib.sha256((payload / prefix / name).read_bytes()).hexdigest()
                for name in ('Ext2Fsd.sys', 'Ext2Fsd.inf', 'Ext2Fsd.cat', 'ext4ctl.exe', 'Install-Ext4.ps1')
            }
        options = dict(
            Mode=mode,
            DriverSha256=hashes['package']['Ext2Fsd.sys'],
            OldDriverSha256=hashes['old-package']['Ext2Fsd.sys'],
        )
        (payload / 'symlink-options.json').write_text(json.dumps(options))
        (directory / 'package.json').write_text(json.dumps(hashes, indent=2))
        answer(directory / 'updated.iso', payload, BASE / 'answer.clixml')


def check_role_records(text, mode):
    records = []
    observations = []
    for line in text.splitlines():
        try:
            value = json.loads(line.strip())
        except ValueError:
            continue
        if not isinstance(value, dict):
            continue
        if value.get('result') == 'observed':
            observations.append(value)
        elif value.get('result') == 'passed' and value.get('role') in ('mapped', 'unmapped'):
            records.append(value)
    phases = ('cold',) if mode == 'upgrade' else ('initial', 'cold')
    expected_pairs = {(phase, role) for phase in phases for role in ('mapped', 'unmapped')}
    observed_pairs = {(row['phase'], row['role']) for row in records}
    if expected_pairs != observed_pairs or len(records) != len(expected_pairs):
        raise ValueError('Missing or duplicated successful role and boot phase')
    if mode == 'upgrade' and (len(observations) != 1 or any(
        observations[0]['paths'][name]['normal'].get('winerror') != 5
        for name in ('bin', 'bin/tool.txt', 'lib', 'lib/pkg/library.txt')
    )):
        raise ValueError('The old driver did not reproduce the mapped-user lookup failure')
    return records


def run(name, mode, package, old, fixture, expected_driver, expected_old):
    import re
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', name):
        raise ValueError('Use a bounded lowercase run name')
    configure_base()
    if not (BASE / 'ready.json').is_file():
        raise RuntimeError('Provision the isolated symlink base first')
    fixture = fixture.resolve(strict=True)
    package = package.resolve(strict=True)
    old = old.resolve(strict=True)
    actual_driver = hashlib.sha256((package / 'Ext2Fsd.sys').read_bytes()).hexdigest()
    if actual_driver != expected_driver.lower():
        raise ValueError('Candidate differs from the explicitly requested signed SYS hash')
    if hashlib.sha256((old / 'Ext2Fsd.sys').read_bytes()).hexdigest() != expected_old.lower():
        raise ValueError('Old package differs from the approved public .3 baseline')
    if lab.BUILD not in fixture.parents or fixture.stat().st_size != 69632512:
        raise ValueError('Expected generated fixture under build')
    expected = hashlib.sha256(fixture.read_bytes()).hexdigest()
    directory = lab.LAB / 'symlink-runs' / name
    # Keep exited process handles alive until cleanup checks their recorded PIDs.
    # Otherwise Windows may reuse a PID between boot completion and the oracle.
    guests = []
    with fresh_image_run(directory, OWNED, producer='qemu_symlink_lab') as images:
        shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
        lab.prepare_disks(directory, fixture)
        stage(directory, package, old, fixture.with_suffix('.json'), mode)
        for phase in ('Mount', 'Restore'):
            images.guest_launch()
            if not bounded_boot(phase, 'whpx', directory, on_started=guests.append):
                raise RuntimeError('Unexpected test guest reset')
        actual = hashlib.sha256((directory / 'fixture.vhd').read_bytes()).hexdigest()
        if mode == 'upgrade' and actual != expected:
            raise ValueError('Read-only upgrade/navigation changed fixture bytes')
        if hashlib.sha256(fixture.read_bytes()).hexdigest() != expected:
            raise ValueError('Generated source input changed')
        text = '\n'.join(
            (directory / (phase + '-serial.log')).read_text(errors='replace')
            for phase in ('mount', 'restore')
        )
        if mode == 'upgrade' and (
            'UPGRADE_STAGING_SUCCEEDED_RESTART_REQUIRED' not in text
            or 'UPGRADE_PRESERVED_PERMANENT_LETTER_WITHOUT_EXPLICIT_MOUNT' not in text
        ):
            raise ValueError('Missing actual upgrade/permanent restoration proof')
        records = check_role_records(text, mode)
        root = '/mnt/' + lab.ROOT.drive[0].lower() + lab.ROOT.as_posix()[2:]
        with (directory / 'linux-oracle.log').open('w') as log:
            subprocess.run(
                [
                    'wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'python3',
                    root + '/tests/symlink_oracle.py',
                    root + '/' + (directory / 'fixture.vhd').relative_to(lab.ROOT).as_posix(),
                    root + '/' + fixture.relative_to(lab.ROOT).as_posix(),
                    *(['--written'] if mode == 'rw' else []),
                ],
                check=True,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        result = dict(
            result='pass',
            mode=mode,
            source_vhd_sha256=expected,
            output_vhd_sha256=actual,
            readonly_bytes_identical=(actual == expected) if mode == 'upgrade' else None,
            package=json.loads((directory / 'package.json').read_text()),
            roles=records,
            upgrade_and_permanent_restore_verified=(mode == 'upgrade'),
            strict_linux_oracle=True,
        )
        (directory / 'result.json').write_text(json.dumps(result, indent=2))
    cleanup_report = json.loads((directory / 'image-cleanup.json').read_text())
    cleanup_status = (
        'images disposed after oracle'
        if cleanup_report.get('remaining_count') == 0
        else 'images retained pending a positive guest-exit check'
    )
    print(f'Symlink {mode} guest regression passed; {cleanup_status}.', flush=True)


def cleanup(fixture):
    """Explicit final consumer: refuse unknown/live guests, remove exact names."""
    source = Path(fixture).absolute()
    if source != (lab.BUILD / 'tests/symlink-fixture-v1.vhd').absolute():
        raise ValueError('Cleanup only owns the generated default symlink source')
    configure_base()
    report = {}
    directories = []
    runs = lab.LAB / 'symlink-runs'
    if runs.exists():
        for directory in runs.iterdir():
            if not directory.is_dir():
                continue
            validate_run_directory(directory)
            if any((directory / name).exists() for name in ('runner.lock', 'runner-linux.lock')):
                raise RuntimeError(f'Symlink run still active or uncertain: {directory.name}')
            inventory = dispose_run_images(directory, OWNED, keep_images=True)
            receipt_path = directory / 'image-cleanup.json'
            receipt = json.loads(receipt_path.read_text()) if receipt_path.is_file() else {}
            certified_empty = (
                inventory['remaining_count'] == 0
                and receipt.get('producer') == 'qemu_symlink_lab'
                and receipt.get('guest_stopped') is True
                and receipt.get('remaining_count') == 0
            )
            if not certified_empty and not run_guest_stopped(directory):
                raise RuntimeError(f'Symlink run still active or uncertain: {directory.name}')
            directories.append(directory)
    if BASE.exists():
        owned_base()
        base_image_inventory()
        if (
            any((BASE / name).exists() for name in ('runner.lock', 'runner-linux.lock'))
            or not base_guest_stopped()
        ):
            raise RuntimeError('Base guest still active or uncertain')
        dispose_run_images(BASE, BASE_IMAGES, keep_images=True)
    if source.parent.exists():
        dispose_run_images(source.parent, (source.name,), keep_images=True)

    # All arguments, ownership and stopped-guest checks precede any deletion.
    for directory in directories:
        report[directory.name] = dispose_run_images(directory, OWNED)
    if BASE.exists():
        report['base'] = dispose_run_images(BASE, BASE_IMAGES)
        if base_image_inventory():
            raise RuntimeError('Base images remain after cleanup')
        (BASE / 'answer.clixml').unlink(missing_ok=True)
        archive = BASE.with_name(f'{BASE.name}-cleaned-{time.time_ns()}')
        if BASE.parent.resolve() != lab.LAB.resolve() or archive.exists():
            raise ValueError('Unexpected base log archive destination')
        (BASE / 'ready.json').unlink(missing_ok=True)
        (BASE / 'base-cleanup.json').write_text(json.dumps(
            dict(
                producer='qemu_symlink_lab',
                guest_stopped=True,
                images_remaining=0,
            ),
            indent=2,
        ))
        BASE.rename(archive)
        report['base']['logs_retained_at'] = str(archive)
    if source.parent.exists():
        report['source'] = dispose_run_images(source.parent, (source.name,))
    lab.VM.mkdir(parents=True, exist_ok=True)
    (lab.VM / 'symlink-final-cleanup.json').write_text(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provision', action='store_true')
    parser.add_argument('--cleanup', action='store_true')
    parser.add_argument('--run-name')
    parser.add_argument('--mode', choices=('upgrade', 'rw'))
    parser.add_argument('--package-dir', type=Path)
    parser.add_argument('--old-package', type=Path, default=lab.BUILD / 'upgrade-check/old-0.71.1.3')
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/symlink-fixture-v1.vhd')
    parser.add_argument('--expected-driver-sha256')
    parser.add_argument('--expected-old-driver-sha256')
    args = parser.parse_args()
    if args.provision:
        provision()
    elif args.cleanup:
        cleanup(args.fixture)
    elif (
        args.run_name
        and args.mode
        and args.package_dir
        and args.expected_driver_sha256
        and args.expected_old_driver_sha256
    ):
        run(
            args.run_name,
            args.mode,
            args.package_dir,
            args.old_package,
            args.fixture,
            args.expected_driver_sha256,
            args.expected_old_driver_sha256,
        )
    else:
        parser.error('Choose --provision or the run/package options plus explicit old/new SYS hashes')
