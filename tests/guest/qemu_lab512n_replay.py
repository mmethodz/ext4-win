"""Mount genuine Linux journals with the separately bound experimental driver."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import uuid

import qemu_lab as lab
from qemu_write_lab import bounded_boot, stage_media
from qemu_format_lab import outside_digest, assert_outside
from image_lifecycle import fresh_image_run

OWNED = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def run(directory, raw, layout_file, case, package, created=False, handoff_boot=False):
    original = raw.read_bytes()
    row = json.loads(layout_file.read_text())[case]
    identity = str(uuid.UUID(bytes=original[1024 + 104:1024 + 120]))
    sys.path.insert(0, str(lab.HERE.parent))
    from journal_replay import crc32c
    sb = original[1024:2048]
    if (len(original) != 64 * 1024**2 or hashlib.sha256(original).hexdigest() != row['sha256'] or
            sb[120:136] != b'EXT4LAB512N_TEST' or
            crc32c(sb[:1020]) != struct.unpack_from('<I', sb, 1020)[0] or
            not struct.unpack_from('<I', sb, 96)[0] & 4 or
            not struct.unpack_from('>I', original, row['journal'][0] * 4096 + 28)[0]):
        raise ValueError('Expected immutable independent naturally checksummed active Linux journal')
    marker = package / 'LAB-512N-DO-NOT-INSTALL.txt'
    if not marker.is_file() or identity.lower() not in marker.read_text().lower():
        raise ValueError('Research package must explicitly bind this generated filesystem UUID')
    signature = hashlib.sha256((package / 'Ext2Fsd.sys').read_bytes()).hexdigest()
    with fresh_image_run(directory, OWNED, producer='qemu_lab512n_replay',
                         handoff=('fixture.vhd',) if handoff_boot else ()) as images:
        if (lab.LAB / 'stage.txt').read_text().strip() != 'Complete':
            raise RuntimeError('Prepare the initial read-only guest first')
        shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
        lab.prepare_disks(directory)
        with (directory / 'fixture.vhd').open('r+b') as target:
            target.seek(1048576)
            target.write(original)
        (directory / 'outside.sha256').write_text(outside_digest(directory / 'fixture.vhd'))
        boot = row.get('boot_sha256',{})
        extra_files = [lab.HERE.parent / 'native_lab_replay.py']
        if boot:
            (directory / 'lab-boot-manifest.json').write_text(json.dumps(boot,indent=2))
            extra_files.append(directory / 'lab-boot-manifest.json')
        (directory / 'input.json').write_text(json.dumps(dict(
            case=case, source=row['source'], input_raw_sha256=row['sha256'],
            uuid=identity, visible_mount_path=row['visible_mount_path'],
            source_pid1_sha256=row.get('pid1_sha256'),
            input_primary_crc=row['input_primary_crc'], driver_sha256=signature,
            logical_sector_bytes=512, physical_sector_bytes=512,
            experimental=True), indent=2))
        stage_media(directory, dict(DriverSha256=signature,CreateOwnedFile=created,BootManifest=bool(boot)),
                    workload=lab.HERE / 'Test-Lab512nReplay.ps1', package_dir=package,
                    extra_files=extra_files)
        drive = lab.drive
        def fixed512(path, fmt, id, slot, optical=False, boot=None):
            return [value.replace('physical_block_size=4096', 'physical_block_size=512')
                    for value in drive(path, fmt, id, slot, optical, boot)]
        lab.drive = fixed512
        try:
            for stage in ('Mount', 'Restore'):
                images.guest_launch()
                if not bounded_boot(stage, 'whpx', directory):
                    raise RuntimeError('Unexpected replay guest reset')
                assert_outside(directory,stage)
        finally:
            lab.drive = drive
        with (directory / 'fixture.vhd').open('rb') as current:
            current.seek(1048576+1024)
            final_sb = current.read(1024)
        def features(value):
            compat,incompat,rocompat = struct.unpack_from('<III',value,92)
            return (compat,incompat & ~4,rocompat)
        if features(final_sb) != features(sb) or final_sb[104:136] != sb[104:136]:
            raise ValueError('Windows changed filesystem features, UUID or label')
        wsl_root = '/mnt/' + lab.ROOT.drive[0].lower() + lab.ROOT.as_posix()[2:]
        image_path = wsl_root + '/' + (directory / 'fixture.vhd').relative_to(lab.ROOT).as_posix()
        tokens = []
        for stage in ('mount','restore'):
            for line in (directory / (stage+'-serial.log')).read_text().splitlines():
                try:
                    result = json.loads(line)
                except ValueError:
                    continue
                if isinstance(result,dict) and result.get('role') in ('mapped','unmapped'):
                    if result.get('result') != 'passed' or result['token']['elevated'] or result['token']['administrators_enabled']:
                        raise ValueError('Guest workload did not use the requested non-elevated caller')
                    tokens.append(dict(boot=stage,**result))
        expected = {('mount','mapped','write'),('mount','unmapped','deny'),
                    ('restore','mapped','cold-read'),('restore','unmapped','deny')}
        if (len(tokens) != 4 or {(t['boot'],t['role'],t.get('phase')) for t in tokens} != expected or
                any(t.get('uid') != 1000 or t.get('gid') != 1000 or t.get('created') != created
                    for t in tokens if t['role']=='mapped') or
                any(t['win32_errors'] != [5,5] for t in tokens if t['role']=='unmapped')):
            raise ValueError('Missing mapped/unmapped permission or token evidence')
        if boot and any(t.get('boot_hashes') != boot for t in tokens if t['role']=='mapped'):
            raise ValueError('Missing initial/cold Windows boot-payload hash proof')
        (directory / 'limited-token-results.json').write_text(json.dumps(tokens,indent=2))
        with (directory / 'linux-replay.log').open('w') as log:
            subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'unshare', '--mount',
                            '--propagation', 'private', 'python3', wsl_root + '/tests/native_lab_replay.py',
                            'linux', image_path, *(['--create'] if created else []),
                            *(['--boot-manifest',wsl_root+'/'+(directory/'lab-boot-manifest.json').relative_to(lab.ROOT).as_posix()] if boot else [])],
                           check=True, stdout=log, stderr=subprocess.STDOUT)
        if hashlib.sha256(raw.read_bytes()).hexdigest() != row['sha256']:
            raise ValueError('Independent source fixture changed')
        if handoff_boot:
            images.fingerprints['fixture.vhd'] = dict(
                sha256=hashlib.sha256((directory/'fixture.vhd').read_bytes()).hexdigest(),
                partition_sha256=lab.fixture_digest(directory/'fixture.vhd').hex())
        (directory / 'replay-result.json').write_text(json.dumps(dict(
            result='passed', case=case, experimental=True, driver_sha256=signature,
            qualification='UUID-bound noncanonical primary-superblock experiment; emulated storage only',
            input_raw_sha256=row['sha256'], native_recovery_append_cold_read=True,
            mapped_non_elevated_uid=1000,mapped_non_elevated_gid=1000,
            unmapped_win32_access_denied=True, mapped_file_created=created,
            generated_gpt_boot_area_outside_partition_and_vhd_footer_unchanged=True,
            original_ext4_feature_flags_uuid_label_preserved=True,
            boot_payload_hashes_preserved=boot or None,
            stock_linux_strict_before_write_after=True,
            resulting_partition_sha256=lab.fixture_digest(directory / 'fixture.vhd').hex()), indent=2))
        print('Live guarded Linux-to-Windows512n replay, cold read, and stock Linux handoff passed.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--input-dir', required=True, type=Path)
    parser.add_argument('--case', choices=('debugfs','kernel-matched'), required=True)
    parser.add_argument('--package-dir', required=True, type=Path)
    parser.add_argument('--create',action='store_true',help='create inside Linux-preseeded mapped-home')
    parser.add_argument('--handoff-boot',action='store_true',help='retain only final VHD for the declared Linux boot consumer')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', args.run_name):
        parser.error('Use a bounded lowercase run name')
    run(lab.LAB / 'lab512n-replay-runs' / args.run_name,
        args.input_dir / (args.case + '-crash.raw'), args.input_dir / 'inputs.json',
        args.case,args.package_dir,args.create,args.handoff_boot)
