"""Cold-boot a generated Windows-written ext4 root with stock Ubuntu's kernel.

Direct QEMU kernel/initramfs load -> ext4 mount -> switch_root -> custom static
PID1. This is not a Mint desktop, UEFI or GRUB execution test. A separate
official GRUB userspace reader checks exact /boot bytes before and after.
"""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

from image_lifecycle import consume_image_handoff
from lab_artifacts import dispose_run_images, validate_run_directory

ROOT = Path(__file__).resolve().parents[2]
QEMU = ROOT / 'build/vm/qemu'


def linux_path(path):
    value = path.resolve().as_posix()
    return '/mnt/' + value[0].lower() + value[2:]


def oracle(media, image, directory, windows, after):
    subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'python3',
                    linux_path(ROOT / 'tests/cold_boot_oracle.py'), linux_path(media),
                    linux_path(image), linux_path(directory), *(['--windows'] if windows else []),
                    *(['--after'] if after else [])], check=True, timeout=60)


def boot(media, directory, image, windows, on_started):
    fmt, device = ('vpc', '/dev/vda1') if image.suffix == '.vhd' else ('raw', '/dev/vda')
    serial, diagnostics = directory / 'serial.log', directory / 'qemu.log'
    command = [QEMU / 'qemu-system-x86_64.exe', '-L', QEMU / 'share', '-name', 'Ext4-Ubuntu-Root-Oracle',
               '-machine', 'q35', '-accel', 'whpx', '-cpu', 'host', '-smp', '1', '-m', '512',
               '-kernel', media / 'vmlinuz', '-initrd', media / 'initramfs.cpio.gz',
               '-append', f'console=ttyS0,115200 earlyprintk=serial panic=-1 rdinit=/init fixture_device={device} expect_windows={int(windows)}',
               '-drive', f'if=none,id=ext4root,format={fmt},file={image.as_posix()}',
               '-device', 'virtio-blk-pci,drive=ext4root,logical_block_size=512,physical_block_size=512',
               '-nic', 'none', '-display', 'none', '-monitor', 'none', '-no-reboot',
               '-serial', 'file:' + serial.as_posix()]
    started = time.monotonic()
    with diagnostics.open('wb') as output:
        guest = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
        try:
            on_started(guest)
            (directory / 'process.json').write_text(json.dumps(dict(pid=guest.pid, command=list(map(str, command))), indent=2))
            guest.wait(timeout=90)
        finally:
            if guest.poll() is None:
                guest.terminate()
                try: guest.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    guest.kill(); guest.wait(timeout=10)
            if guest.poll() is None: raise RuntimeError('Owned Linux guest has not positively exited')
    text = serial.read_text(errors='replace') if serial.exists() else ''
    if guest.returncode or 'EXT4_COLD_BOOT_FAIL' in text or 'EXT4_INITRAMFS_FAIL' in text:
        raise RuntimeError('Cold Linux root failed; see retained serial.log and qemu.log')
    if text.count('EXT4_COLD_BOOT_PASS ') != 1 or f'windows={int(windows)} ' not in text:
        raise RuntimeError('No unique root PID1 success marker')
    if 'release=6.8.0-149-generic' not in text or 'pid=1 root=ext4' not in text:
        raise RuntimeError('Unexpected cold kernel or root mount')
    if '/boot/vmlinuz-linux: OK' not in text or '/boot/initramfs-linux: OK' not in text:
        raise RuntimeError('PID1 did not validate /boot hashes')
    if 'ruid=1000 euid=1000 rgid=1000 egid=1000 supplementary_groups=0' not in text:
        raise RuntimeError('No fully nonprivileged numeric Linux identity proof')
    return dict(result='pass', pid=guest.pid, exit_code=guest.returncode,
                seconds=time.monotonic() - started, stock_kernel='6.8.0-149-generic',
                direct_kernel_load=True, switched_to_ext4_root=True, root_pid=1,
                efi_execution=False, grub_execution=False,
                boot_path='QEMU default PC firmware with -kernel/-initrd; no EFI image or GRUB configured',
                markers=[line.strip() for line in text.splitlines() if 'EXT4_' in line or ': OK' in line])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--media', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--run-name', required=True, choices=('baseline', 'post-windows'))
    parser.add_argument('--windows', action='store_true')
    parser.add_argument('--handoff', action='store_true')
    args = parser.parse_args()
    media = validate_run_directory(args.media)
    directory = media / args.run_name
    directory.mkdir(exist_ok=True)
    source = args.source.resolve(strict=True)
    if ROOT / 'build' not in source.parents or source.is_symlink(): parser.error('Use a generated build image')
    owned = 'cold-boot.vhd' if source.suffix == '.vhd' else 'cold-boot.raw'
    image = directory / owned
    lock = directory / 'runner.lock'
    with lock.open('x') as owner: owner.write(str(__import__('os').getpid()))
    if image.exists() or (directory / 'report.json').exists():
        lock.unlink()
        parser.error('Choose an unused cold-boot run')
    report = dict(result='incomplete', scope=__doc__, windows=args.windows)
    stopped, created = True, False
    try:
        provenance = json.loads((media / 'media-provenance.json').read_text())
        for name, field in (('vmlinuz', 'kernel_sha256'), ('initramfs.cpio.gz', 'initramfs_sha256')):
            if hashlib.sha256((media / name).read_bytes()).hexdigest() != provenance[field]:
                raise ValueError('External boot media changed: ' + name)
        context = consume_image_handoff(source, 'qemu_lab512n_replay') if args.handoff else contextlib.nullcontext(source.read_bytes())
        with context as data:
            report['input_sha256'] = hashlib.sha256(data).hexdigest()
            with image.open('xb') as target:
                created = True
                target.write(data)
            report['media'] = provenance
            oracle(media, image, directory, args.windows, False)
            stopped = False
            launched = []
            try: report['cold_boot'] = boot(media, directory, image, args.windows, launched.append)
            finally: stopped = not launched or launched[0].poll() is not None
            oracle(media, image, directory, args.windows, True)
            report['before'] = json.loads((directory / 'before-oracle.json').read_text())
            report['after'] = json.loads((directory / 'after-oracle.json').read_text())
            report['result'] = 'pass'
    except BaseException as error:
        report.update(result='fail', error=repr(error)); raise
    finally:
        if stopped and created:
            report['cleanup'] = dispose_run_images(directory, (owned,))
            if not args.handoff and source == media / 'fixture-final/source-recovered.raw':
                report['source_cleanup'] = dispose_run_images(source.parent, (source.name,))
        try: (directory / 'report.json').write_text(json.dumps(report, indent=2))
        finally:
            if stopped: lock.unlink()


if __name__ == '__main__': main()
