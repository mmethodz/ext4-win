"""Compare a signed package on a private fixture using one prepared Windows OS."""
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
from image_lifecycle import fresh_image_run

OWNED = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def run(directory, fixture, manifest, package, tag, identity_remap=False):
    with fresh_image_run(directory, OWNED, producer='qemu_smallfile_lab') as images:
        if (lab.LAB / 'stage.txt').read_text().strip() != 'Complete':
            raise RuntimeError('Prepare the initial read-only Windows lab first.')
        shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
        lab.prepare_disks(directory, fixture)
        expected_partition = lab.fixture_digest(fixture).hex()
        expected_manifest = json.loads(manifest.read_text(encoding='utf-8-sig'))
        staged_manifest = directory / 'bench-paths.json'
        shutil.copyfile(manifest, staged_manifest)
        stage_media(directory, {'Tag': tag, 'IdentityRemap': identity_remap}, workload=lab.HERE / 'Test-NativeSmallFile.ps1',
                    extra_files=(lab.HERE.parent / 'native_smallfile_bench.py',
                                 lab.HERE.parent / 'native_tree_size.py',
                                 lab.HERE.parent / 'native_identity_remap.py', staged_manifest), package_dir=package)
        reports = {}
        def boot_read_only_512n(stage):
            original_drive = lab.drive
            def drive(path, fmt, id, slot, optical=False, boot=None):
                result = original_drive(path, fmt, id, slot, optical, boot)
                if id == 'fixture':
                    result[-1] = result[-1].replace('physical_block_size=4096', 'physical_block_size=512')
                return result
            lab.drive = drive
            try:
                return bounded_boot(stage, 'whpx', directory)
            finally:
                lab.drive = original_drive
        for stage, phase in [('Mount', 'Initial'), ('Restore', 'AfterRestart')]:
            images.guest_launch()
            if not boot_read_only_512n(stage):
                raise RuntimeError('Unexpected reboot during benchmark.')
            if lab.fixture_digest(directory / 'fixture.vhd').hex() != expected_partition:
                raise RuntimeError(f'Read-only benchmark changed the filesystem bytes during {phase}.')
            text = (directory / f'{stage.lower()}-serial.log').read_text(errors='replace')
            captured = {}
            for kind, encoded in re.findall(rf'EXT4SMALLFILE (Driver|Manifest|Bench|Tree|Identity) {phase} ([A-Za-z0-9+/=]+)', text):
                data = json.loads(base64.b64decode(encoded).decode('utf-8-sig'))
                (directory / f'{phase.lower()}-{kind.lower()}.json').write_text(json.dumps(data, indent=2))
                captured[kind] = data
            expected_reports = {'Driver', 'Manifest', 'Bench', 'Tree'}
            if identity_remap and phase == 'AfterRestart':
                expected_reports.add('Identity')
            if set(captured) != expected_reports:
                raise RuntimeError(f'Missing guest reports for {phase}.')
            if captured['Manifest'] != expected_manifest:
                raise RuntimeError('Guest manifest differs from the golden input.')
            bench = captured['Bench']
            package_hash = json.loads((directory / 'package.json').read_text())['Ext2Fsd.sys']
            if captured['Driver']['InstalledSHA256'] != package_hash or captured['Driver']['PackagedSHA256'] != package_hash:
                raise RuntimeError('Installed driver does not match selected package.')
            if bench['elevated'] is not False or len(bench['selected_paths']) != 200:
                raise RuntimeError('Benchmark caller or matched path count is invalid.')
            if len(bench['results']) != 3 or any(row['workload'] != 'read-all-hash' or
                   row['successes'] != 200 or row['failed_samples'] or
                   row['bytes_read'] != 200 * 4096 or
                   row['digests_verified_after_operation_timer'] != 200 for row in bench['results']):
                raise RuntimeError('Benchmark failed an open/read/hash/close validation.')
            if any(row['files'] != 512 or row['logical_bytes'] != 512 * 4096
                   for row in captured['Tree']['runs']):
                raise RuntimeError('Recursive-size workload reported wrong file totals.')
            reports[phase] = captured
            if 'Identity' in captured:
                identity = captured['Identity']
                if (identity.get('passed') is not True or identity.get('elevated') is not False or
                    [row['allowed'] for row in identity['phases']] != [True, False, True] or
                    identity['phases'][1]['access_denied'] != [5] * 8 or
                    any(row['pid'] != identity['pid'] for row in identity['phases'])):
                    raise RuntimeError('Same-token live unmap/remap permission check failed.')
        if reports['Initial']['Manifest'] != reports['AfterRestart']['Manifest']:
            raise RuntimeError('Cold boot changed the benchmark manifest.')
        if reports['Initial']['Bench']['selected_paths_sha256'] != reports['AfterRestart']['Bench']['selected_paths_sha256']:
            raise RuntimeError('Cold boot selected different paths.')
        result = dict(tag=tag, package=json.loads((directory / 'package.json').read_text()),
                      source_fixture_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest(),
                      source_partition_sha256=expected_partition, read_only_partition_unchanged=True,
                      resulting_partition_sha256=lab.fixture_digest(directory / 'fixture.vhd').hex(),
                      geometry=dict(logical=512, physical=512, filesystem_block=4096),
                      files=512, file_bytes=4096, selected=200, passes=3,
                      caller='local non-administrator benchmapped, UID/GID1000, limited batch task',
                      mount_mode='read-only on both boots; Linux-preseeded golden fixture and manifest',
                      cache='Uncontrolled first/repeat passes; tree follows hashes; no cold-cache claim.',
                      live_identity_remap='passed' if identity_remap else 'not requested',
                      windows='passed')
        (directory / 'smallfile-result.json').write_text(json.dumps(result, indent=2))
        wsl_root = '/mnt/' + lab.ROOT.drive[0].lower() + lab.ROOT.as_posix()[2:]
        wsl_directory = wsl_root + '/' + directory.relative_to(lab.ROOT).as_posix()
        subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'python3',
                        wsl_root + '/tests/verify_smallfile.py', wsl_directory], check=True)
        print(f'{tag}: limited matched200 reads/hashes and recursive sizes passed before/after restart; Linux verified all512 files.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--package-dir', required=True, type=Path)
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/ext4-native.vhd')
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--identity-remap', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Use a bounded lowercase run name.')
    run(lab.LAB / 'smallfile-runs' / args.run_name, args.fixture, args.manifest,
        args.package_dir, args.run_name, args.identity_remap)


if __name__ == '__main__':
    main()
