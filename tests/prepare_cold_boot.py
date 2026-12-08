"""Prepare official Ubuntu kernel/initramfs and a tiny generated ext4 root.

No package installation: authenticated Ubuntu .debs are extracted under build.
The root is a purpose-built PID1 test, not a Linux Mint desktop installation.
"""
import argparse
import ctypes as C
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess

from lab_recovery_linux import Tools, make_base, kernel_capture

ROOT = Path(__file__).resolve().parents[1]
VERSION = '6.8.0-149-generic'
UUID = '0c3f6db2-e520-4a63-8fbd-b036f08bd521'


def archive(root, destination):
    out = bytearray()
    def entry(name, mode, payload=b'', major=0, minor=0):
        fields = [len(out) + 1, mode, 0, 0, 1, 0, len(payload), 0, 0, major, minor, len(name.encode()) + 1, 0]
        out.extend(('070701' + ''.join(f'{value:08x}' for value in fields)).encode())
        out.extend(name.encode() + b'\0'); out.extend(bytes((-len(out)) % 4))
        out.extend(payload); out.extend(bytes((-len(out)) % 4))
    for path in sorted(root.rglob('*')):
        name = path.relative_to(root).as_posix()
        if path.is_symlink(): entry(name, stat.S_IFLNK | 0o777, os.readlink(path).encode())
        elif path.is_dir(): entry(name, stat.S_IFDIR | 0o755)
        else: entry(name, stat.S_IFREG | (path.stat().st_mode & 0o777), path.read_bytes())
    entry('dev/console', stat.S_IFCHR | 0o600, major=5, minor=1)
    entry('TRAILER!!!', 0)
    with gzip.GzipFile(destination, 'wb', mtime=0) as stream: stream.write(out)


def decompress(source):
    data = source.read_bytes()
    if source.suffix != '.zst': return data
    lib = C.CDLL('libzstd.so.1')
    lib.ZSTD_getFrameContentSize.argtypes = [C.c_void_p, C.c_size_t]
    lib.ZSTD_getFrameContentSize.restype = C.c_ulonglong
    lib.ZSTD_decompress.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    lib.ZSTD_decompress.restype = C.c_size_t
    lib.ZSTD_isError.argtypes = [C.c_size_t]; lib.ZSTD_isError.restype = C.c_uint
    length = lib.ZSTD_getFrameContentSize(data, len(data))
    if length <= 0 or length > 32 * 1024**2: raise ValueError('Unbounded module decompression')
    output = C.create_string_buffer(length)
    result = lib.ZSTD_decompress(output, length, data, len(data))
    if lib.ZSTD_isError(result) or result != length: raise ValueError('Invalid compressed module')
    return output.raw


def media(directory):
    tools = Tools(directory)
    extract, initrd = directory / 'packages', directory / 'initramfs'
    extract.mkdir(); initrd.mkdir()
    report = dict(scope=__doc__, packages=[], kernel_release=VERSION, builtin_modules=[])
    try:
        release = Path('/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease')
        tools.run('gpgv', '--keyring', '/usr/share/keyrings/ubuntu-archive-keyring.gpg', release)
        report['verified_inrelease_sha256'] = hashlib.sha256(release.read_bytes()).hexdigest()
        for deb in directory.glob('*.deb'):
            name = tools.run('dpkg-deb', '-f', deb, 'Package').decode().strip()
            version = tools.run('dpkg-deb', '-f', deb, 'Version').decode().strip()
            metadata = tools.run('apt-cache', 'show', f'{name}={version}').decode()
            records = [dict(line.split(': ', 1) for line in stanza.splitlines() if ': ' in line)
                       for stanza in metadata.strip().split('\n\n')]
            digest = hashlib.sha256(deb.read_bytes()).hexdigest()
            match = next(record for record in records if record.get('SHA256') == digest)
            report['packages'].append(dict(name=name, version=version, sha256=digest,
                uri='http://archive.ubuntu.com/ubuntu/' + match['Filename']))
            tools.run('dpkg-deb', '-x', deb, extract)
            deb.unlink()  # Final package consumer: extraction + hash verification.
        kernel = extract / 'boot' / ('vmlinuz-' + VERSION)
        shutil.copyfile(kernel, directory / 'vmlinuz')
        modules = extract / 'lib/modules' / VERSION
        if not modules.exists(): modules = extract / 'usr/lib/modules' / VERSION
        if extract.resolve() not in modules.resolve().parents: raise ValueError('Redirected package modules')
        tools.run('depmod', '-b', extract, VERSION)
        selected = {}
        for name in ('ext4', 'virtio_pci', 'virtio_blk', 'crc32c_generic'):
            text = tools.run('modprobe', '-d', extract, '-S', VERSION, '--show-depends', name).decode()
            if text.strip() == f'builtin {name}': report['builtin_modules'].append(name)
            for line in text.splitlines():
                if line.startswith('insmod '):
                    source = Path(line.split()[1]); relative = source.relative_to(modules)
                    selected[relative.as_posix()] = source
        target = initrd / 'lib/modules' / VERSION
        target.mkdir(parents=True)
        for relative, source in selected.items():
            output = target / relative.removesuffix('.zst')
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(decompress(source))
        lines = []
        for line in (modules / 'modules.dep').read_text().splitlines():
            if line.split(':', 1)[0] in selected:
                lines.append(line.replace('.zst', ''))
        (target / 'modules.dep').write_text('\n'.join(lines) + '\n')
        for name in ('bin', 'dev', 'proc', 'sys', 'newroot'):
            (initrd / name).mkdir()
        busybox = extract / 'bin/busybox'
        if not busybox.exists(): busybox = extract / 'usr/bin/busybox'
        shutil.copyfile(busybox, initrd / 'bin/busybox'); (initrd / 'bin/busybox').chmod(0o755)
        shutil.copyfile(busybox, directory / 'busybox-static')
        (initrd / 'bin/sh').symlink_to('busybox')
        script = '''#!/bin/sh
BB=/bin/busybox
$BB mount -t devtmpfs devtmpfs /dev
$BB mount -t proc proc /proc
$BB mount -t sysfs sysfs /sys
fail() { echo "EXT4_INITRAMFS_FAIL $*"; $BB poweroff -f; }
for m in crc32c_generic ext4 virtio_pci virtio_blk; do $BB modprobe "$m" || fail "module-$m"; done
device=
for arg in $($BB cat /proc/cmdline); do case "$arg" in fixture_device=*) device=${arg#fixture_device=};; esac; done
[ -n "$device" ] || fail missing-device
for i in 1 2 3 4 5; do [ -b "$device" ] && break; $BB sleep 1; done
$BB blkid "$device"
$BB mount -t ext4 -o rw "$device" /newroot || fail root-mount
for m in dev proc sys; do $BB mount --move /$m /newroot/$m || fail move-$m; done
exec $BB switch_root /newroot /sbin/init
fail switch-root
'''
        if not selected:
            script = script.replace('for m in crc32c_generic ext4 virtio_pci virtio_blk; do $BB modprobe "$m" || fail "module-$m"; done',
                                    ': # Required filesystem/block drivers verified built into this stock kernel.')
        (initrd / 'init').write_text(script); (initrd / 'init').chmod(0o755)
        archive(initrd, directory / 'initramfs.cpio.gz')
        tools.run('gcc', '-static', '-Os', '-Wall', '-Wextra', '-Werror', '-s',
                  ROOT / 'tests/cold_boot_init.c', '-o', directory / 'root-init')
        report['modules'] = list(selected)
        report['kernel_sha256'] = hashlib.sha256((directory / 'vmlinuz').read_bytes()).hexdigest()
        report['initramfs_sha256'] = hashlib.sha256((directory / 'initramfs.cpio.gz').read_bytes()).hexdigest()
        report['pid1_source_sha256'] = hashlib.sha256((ROOT / 'tests/cold_boot_init.c').read_bytes()).hexdigest()
        report['pid1_binary_sha256'] = hashlib.sha256((directory / 'root-init').read_bytes()).hexdigest()
        (directory / 'media-provenance.json').write_text(json.dumps(report, indent=2))
    finally:
        for child in (extract, initrd):
            if child.exists() and child.resolve().parent == directory: shutil.rmtree(child)
        tools.save('media')


def fixture(directory, name='fixture'):
    tools = Tools(directory)
    if name not in ('fixture', 'fixture-with-boot', 'fixture-final'): raise ValueError('Unknown private fixture name')
    work = directory / name; work.mkdir()
    seed = work / 'seed'; seed.mkdir()
    try:
        for name in ('dev', 'proc', 'sys', 'sbin', 'etc', 'mapped-home', 'boot', 'bin'):
            (seed / name).mkdir()
        shutil.copyfile(directory / 'root-init', seed / 'sbin/init')
        shutil.copyfile(directory / 'busybox-static', seed / 'bin/busybox')
        shutil.copyfile(directory / 'vmlinuz', seed / 'boot/vmlinuz-linux')
        shutil.copyfile(directory / 'initramfs.cpio.gz', seed / 'boot/initramfs-linux')
        hashes = {name: hashlib.sha256((seed / 'boot' / name).read_bytes()).hexdigest()
                  for name in ('vmlinuz-linux', 'initramfs-linux')}
        (seed / 'boot/expected.sha256').write_text(''.join(f'{digest}  /boot/{name}\n' for name, digest in hashes.items()))
        (seed / 'etc/passwd').write_text('root:x:0:0:root:/root:/sbin/init\nmappeduser:x:1000:1000:Mapped user:/mapped-home:/sbin/init\n')
        (seed / 'etc/group').write_text('root:x:0:\nmappeduser:x:1000:\n')
        (seed / 'root-only.txt').write_text('Only Linux root and an explicitly elevated Windows token may read this.\n')
        base = make_base(work, UUID, tools, seed=seed)
        for path, uid, gid, mode in (('/', 0, 0, '040755'), ('/boot', 0, 0, '040755'),
                                     ('/mapped-home', 1000, 1000, '040700'),
                                     ('/sbin/init', 0, 0, '0100755'),
                                     ('/bin/busybox', 0, 0, '0100755'),
                                     ('/boot/vmlinuz-linux', 0, 0, '0100644'),
                                     ('/boot/initramfs-linux', 0, 0, '0100644'),
                                     ('/boot/expected.sha256', 0, 0, '0100644'),
                                     ('/root-only.txt', 0, 0, '0100600')):
            for field, value in (('uid', uid), ('gid', gid), ('mode', mode)):
                tools.debug(base, f'sif {path} {field} {value}', True)
        tools.fsck(base)
        row = kernel_capture(work, base, tools, matched=True)
        row['boot_sha256'] = {'boot/' + name: digest for name, digest in hashes.items()}
        row['pid1_sha256'] = hashlib.sha256((seed / 'sbin/init').read_bytes()).hexdigest()
        (work / 'inputs.json').write_text(json.dumps({'kernel-matched': row}, indent=2))
        base.unlink()
    except BaseException:
        for path in work.glob('*.raw'): path.unlink()
        raise
    finally:
        shutil.rmtree(seed)
        (directory / 'root-init').unlink(missing_ok=True)
        tools.save('boot-fixture')


def repack(directory):
    """Repair the first archive's loader using recorded package builtin proof."""
    tools = Tools(directory)
    root = directory / 'repack-initramfs'; root.mkdir()
    try:
        report = json.loads((directory / 'media-provenance.json').read_text())
        if report['modules']: raise ValueError('Repack applies only to the initial all-builtin profile')
        log = (directory / 'linux-media.log').read_text()
        builtin = ['crc32c_generic', 'ext4', 'virtio_pci', 'virtio_blk']
        if not all(f'\nbuiltin {name}\n' in log for name in builtin): raise ValueError('Missing builtin package evidence')
        blob = gzip.decompress((directory / 'initramfs.cpio.gz').read_bytes()); at = 0
        while True:
            if blob[at:at + 6] != b'070701': raise ValueError('Unexpected owned initramfs')
            fields = [int(blob[at + 6 + i * 8:at + 14 + i * 8], 16) for i in range(13)]
            at += 110
            name = blob[at:at + fields[11] - 1].decode(); at = (at + fields[11] + 3) & ~3
            content = blob[at:at + fields[6]]; at = (at + fields[6] + 3) & ~3
            if name == 'TRAILER!!!': break
            if '..' in Path(name).parts or name.startswith('/'): raise ValueError('Unexpected archive path')
            path = root / name
            if stat.S_ISDIR(fields[1]): path.mkdir(parents=True, exist_ok=True)
            elif stat.S_ISLNK(fields[1]): path.symlink_to(content.decode())
            elif stat.S_ISREG(fields[1]):
                path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(content); path.chmod(fields[1] & 0o777)
        script = (root / 'init').read_text().replace(
            'for m in crc32c_generic ext4 virtio_pci virtio_blk; do $BB modprobe "$m" || fail "module-$m"; done',
            ': # Required filesystem/block drivers verified built into this stock kernel.')
        (root / 'init').write_text(script); (root / 'init').chmod(0o755)
        shutil.copyfile(root / 'bin/busybox', directory / 'busybox-static')
        archive(root, directory / 'initramfs.cpio.gz')
        tools.run('gcc', '-static', '-Os', '-Wall', '-Wextra', '-Werror', '-s',
                  ROOT / 'tests/cold_boot_init.c', '-o', directory / 'root-init')
        report['builtin_modules'] = builtin
        report['initramfs_sha256'] = hashlib.sha256((directory / 'initramfs.cpio.gz').read_bytes()).hexdigest()
        report['pid1_source_sha256'] = hashlib.sha256((ROOT / 'tests/cold_boot_init.c').read_bytes()).hexdigest()
        report['pid1_binary_sha256'] = hashlib.sha256((directory / 'root-init').read_bytes()).hexdigest()
        (directory / 'media-provenance.json').write_text(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(root); tools.save('media-repack')


def grub(directory):
    tools = Tools(directory)
    extract = directory / 'grub-package'
    try:
        deb, = directory.glob('grub-common_*.deb')
        digest = hashlib.sha256(deb.read_bytes()).hexdigest()
        version = tools.run('dpkg-deb', '-f', deb, 'Version').decode().strip()
        text = tools.run('apt-cache', 'show', 'grub-common=' + version).decode()
        if f'SHA256: {digest}\n' not in text: raise ValueError('GRUB package does not match authenticated APT metadata')
        if not extract.exists(): tools.run('dpkg-deb', '-x', deb, extract)
        shutil.copyfile(extract / 'usr/bin/grub-fstest', directory / 'grub-fstest')
        (directory / 'grub-fstest').chmod(0o755)
        tools.run(directory / 'grub-fstest', '--version')
        deb.unlink()
        (directory / 'grub-provenance.json').write_text(json.dumps(dict(package='grub-common',
            version=version, package_sha256=digest, binary_sha256=hashlib.sha256((directory / 'grub-fstest').read_bytes()).hexdigest(),
            scope='Official Ubuntu GRUB filesystem reader only; no EFI or GRUB boot execution'), indent=2))
    finally:
        if extract.exists() and extract.resolve().parent == directory: shutil.rmtree(extract)
        tools.save('grub-media')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('media', 'fixture', 'repack', 'grub'))
    parser.add_argument('directory', type=Path)
    parser.add_argument('--fixture-name', default='fixture')
    args = parser.parse_args()
    directory = args.directory.resolve(strict=True)
    if os.name == 'nt' or os.geteuid() != 0 or ROOT / 'build' not in directory.parents:
        parser.error('Use root inside a private Linux namespace and a build directory')
    if args.step == 'media': media(directory)
    elif args.step == 'repack': repack(directory)
    elif args.step == 'grub': grub(directory)
    else: fixture(directory, args.fixture_name)
