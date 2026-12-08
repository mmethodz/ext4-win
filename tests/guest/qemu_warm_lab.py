"""One-boot controlled ext4/NTFS/CPU comparison on a read-only Linux fixture."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

import qemu_lab as lab
from qemu_write_lab import bounded_boot, stage_media
from qemu_resource import QemuResourceSampler
from image_lifecycle import fresh_image_run

OWNED = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def run(directory, fixture, manifest, package, tag, require_cache=False, identity_remap=False):
    with fresh_image_run(directory, OWNED, producer='qemu_warm_lab') as images:
        if (lab.LAB / 'stage.txt').read_text().strip() != 'Complete':
            raise RuntimeError('Prepare the initial Windows guest first.')
        shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
        lab.prepare_disks(directory, fixture)
        expected_partition = lab.fixture_digest(fixture).hex()
        expected_manifest = json.loads(manifest.read_text(encoding='utf-8-sig'))
        staged_manifest = directory / 'bench-paths.json'
        shutil.copyfile(manifest, staged_manifest)
        helpers = tuple(lab.HERE.parent / name for name in (
            'native_smallfile_bench.py', 'native_tree_size.py', 'native_identity_remap.py',
            'native_warm_probe.py', 'native_cache_stats.py'))
        workload = lab.HERE / 'Test-NativeSmallFile.ps1'
        (directory / 'source-hashes.json').write_text(json.dumps({
            file.name: hashlib.sha256(file.read_bytes()).hexdigest()
            for file in (*helpers, workload, staged_manifest, Path(__file__),
                         Path(__file__).with_name('qemu_resource.py'))}, indent=2))
        stage_media(directory, dict(Tag=tag, WarmControl=True, RequireCacheStats=require_cache,
                                   IdentityRemap=identity_remap), workload=workload,
                    extra_files=(*helpers, staged_manifest), package_dir=package)
        original_drive = lab.drive

        def drive(path, fmt, id, slot, optical=False, boot=None):
            result = original_drive(path, fmt, id, slot, optical, boot)
            if id == 'fixture':
                result[-1] = result[-1].replace('physical_block_size=4096', 'physical_block_size=512')
            return result

        sampler = QemuResourceSampler(directory / 'host-resources.json')
        lab.drive = drive
        try:
            images.guest_launch()
            if not bounded_boot('Mount', 'whpx', directory, on_started=sampler.start):
                raise RuntimeError('Unexpected controlled-guest reboot.')
        finally:
            lab.drive = original_drive
            sampler.finish()
        if lab.fixture_digest(directory / 'fixture.vhd').hex() != expected_partition:
            raise RuntimeError('Read-only controlled benchmark changed filesystem bytes.')
        captured = {}
        text = (directory / 'mount-serial.log').read_text(errors='replace')
        for kind, encoded in re.findall(r'EXT4SMALLFILE (Driver|Manifest|Warm|CacheBefore|CacheAfter|ResourcesBefore|ResourcesAfter|Identity) Initial ([A-Za-z0-9+/=]+)', text):
            data = json.loads(base64.b64decode(encoded).decode('utf-8-sig'))
            (directory / f'initial-{kind.lower()}.json').write_text(json.dumps(data, indent=2))
            captured[kind] = data
        required = {'Driver', 'Manifest', 'Warm', 'CacheBefore', 'CacheAfter', 'ResourcesBefore', 'ResourcesAfter'}
        if identity_remap:
            required.add('Identity')
        if set(captured) != required or captured['Manifest'] != expected_manifest:
            raise RuntimeError('Controlled guest reports or golden manifest are incomplete.')
        package_hashes = json.loads((directory / 'package.json').read_text())
        if any(captured['Driver'][field] != package_hashes['Ext2Fsd.sys']
               for field in ('InstalledSHA256', 'PackagedSHA256')):
            raise RuntimeError('Controlled guest loaded a different driver image.')
        warm = captured['Warm']
        if (warm.get('complete') is not True or warm.get('elevated') is not False or
            warm.get('ntfs_control_removed') is not True or warm['count'] != 200 or
            len(warm['paired_repeats']) != 4 or len(warm['selected_paths']) != 200):
            raise RuntimeError('Controlled benchmark did not complete as a limited caller.')
        expected_set = hashlib.sha256(''.join(
            name + '\0' + expected_manifest['sha256'][name] + '\n'
            for name in warm['selected_paths']).encode()).hexdigest()
        for pair in warm['paired_repeats']:
            for row in pair['batches'].values():
                if (row['successes'] != 200 or row['failed_samples'] or row['bytes_read'] != 819200 or
                    row['digests_verified_after_operation_timer'] != 200 or row['file_digests_set_sha256'] != expected_set):
                    raise RuntimeError('Controlled ext4/NTFS matched-byte verification failed.')
        if require_cache:
            stats = captured['CacheAfter']
            if not stats['supported'] or any(stats[key] <= 0 for key in ('slots', 'bytes', 'stores', 'hits')):
                raise RuntimeError('The candidate inode cache was not proven allocated and active.')
        if identity_remap:
            identity = captured['Identity']
            if (identity.get('passed') is not True or identity.get('elevated') is not False or
                [row['allowed'] for row in identity['phases']] != [True, False, True] or
                identity['phases'][1]['access_denied'] != [5] * 8 or
                any(row['pid'] != identity['pid'] for row in identity['phases'])):
                raise RuntimeError('Same-token live unmap/remap check failed.')
        result = dict(tag=tag, package=package_hashes,
            source_fixture_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest(),
            source_partition_sha256=expected_partition, resulting_partition_sha256=expected_partition,
            read_only_partition_unchanged=True, geometry=dict(logical=512, physical=512, filesystem_block=4096),
            windows='passed', mode='oneboot controlled warm ext4/NTFS/CPU comparison',
            live_identity_remap='passed' if identity_remap else 'not requested',
            inode_cache_allocated_and_used='passed' if require_cache else 'not required')
        (directory / 'smallfile-result.json').write_text(json.dumps(result, indent=2))
        wsl_root = '/mnt/' + lab.ROOT.drive[0].lower() + lab.ROOT.as_posix()[2:]
        wsl_directory = wsl_root + '/' + directory.relative_to(lab.ROOT).as_posix()
        subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'python3',
                        wsl_root + '/tests/verify_smallfile.py', wsl_directory], check=True)
        print(f'{tag}: controlled ext4/NTFS/CPU, limited-user policy and Linux checks passed.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--package-dir', required=True, type=Path)
    parser.add_argument('--require-cache', action='store_true')
    parser.add_argument('--identity-remap', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Use a bounded lowercase run name.')
    run(lab.LAB / 'warm-runs' / args.run_name, args.fixture, args.manifest,
        args.package_dir, args.run_name, args.require_cache, args.identity_remap)


if __name__ == '__main__':
    main()
