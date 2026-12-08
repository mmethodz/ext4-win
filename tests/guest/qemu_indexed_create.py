"""One supported-512e native indexed create/cold read/Linux run; scoped cleanup."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import qemu_lab as lab
from qemu_write_lab import bounded_boot,stage_media
from image_lifecycle import fresh_image_run
from lab_artifacts import dispose_run_images
from qemu_format_lab import outside_digest,assert_outside

OWNED = ('fixture.vhd','spacer.raw','driver-test.qcow2','updated.iso','uefi-vars.fd')


def default_acl_ack(text,phase):
    prefix = 'DEFAULT_ACL_NATIVE_REFUSAL_ACK '
    values = [json.loads(line[len(prefix):]) for line in text.splitlines() if line.startswith(prefix)]
    if (len(values) != 1 or values[0].get('phase') != phase or
            values[0].get('read') is not True or values[0].get('enumeration') is not True or
            values[0].get('file_create_error') != 50 or values[0].get('mkdir_error') != 50):
        raise ValueError('Missing phase-specific default ACL read/refusal proof')
    return values[0]

def run(name,source,package,expected=None):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}',name): raise ValueError('Invalid generated run name')
    source = source.absolute(); package = package.resolve()
    if source.is_symlink() or source.stat().st_nlink != 1 or not source.resolve().is_relative_to(lab.ROOT/'build/indexed-create-check'):
        raise ValueError('Expected a plain generated indexed-create source below build/')
    manifest_path = source.parent/'guest-fixture.json'
    manifest = json.loads(manifest_path.read_text())
    if (manifest.get('producer') != 'indexed_create.prepare_guest' or manifest.get('consumer') != 'qemu_indexed_create' or
        manifest.get('fixture') != source.name or hashlib.sha256(source.read_bytes()).hexdigest() != manifest['fixture_sha256']):
        raise ValueError('Generated indexed source ownership/hash mismatch')
    acl = manifest.get('default_acl',{})
    if (acl.get('inline') is not True or acl.get('access_acl_absent') is not True or
            acl.get('external_xattr_block') != 0 or acl.get('inline_xattr_indexes') != [3]):
        raise ValueError('Expected the Linux-verified inline default-only ACL source')
    output = lab.LAB/'indexed-create-runs'/name
    accepted = [None]
    try:
        _run(output,source,package,expected,manifest_path,manifest,accepted)
    finally:
        # This producer explicitly hands its one generated source to this sole
        # consumer. Ordinary --fixture inputs without that receipt are refused.
        # Do not consume a rejected/resumable run or unknown/live guest's source.
        if accepted[0] is not None:
            state = json.loads((output/'image-cleanup.json').read_text())
            lock = source.parent/'guest-consumer.lock'
            if lock.read_text() != accepted[0]: raise ValueError('Generated source ownership changed')
            if state.get('guest_stopped') is True:
                if hashlib.sha256(source.read_bytes()).hexdigest() != manifest['fixture_sha256']:
                    raise ValueError('Generated source changed before consumption')
                cleanup = dispose_run_images(source.parent,(source.name,))
                cleanup.update(producer=manifest['producer'],consumer=manifest['consumer'],run=output.name)
                (source.parent/'source-consumed.json').write_text(json.dumps(cleanup,indent=2))
                lock.unlink()

def _run(output,source,package,expected,manifest_path,manifest,accepted):
    with fresh_image_run(output,OWNED,producer='qemu_indexed_create') as images:
        ownership = json.dumps(dict(pid=os.getpid(),run=output.name))
        with (source.parent/'guest-consumer.lock').open('x') as lock: lock.write(ownership)
        accepted[0] = ownership
        shutil.copyfile(lab.FIRMWARE,output/'uefi-vars.fd')
        lab.prepare_disks(output,source)
        shutil.copyfile(manifest_path,output/'fixture-manifest.json')
        signature = hashlib.sha256((package/'Ext2Fsd.sys').read_bytes()).hexdigest()
        stage_media(output,dict(DriverSha256=signature),workload=lab.HERE/'Test-IndexedCreate.ps1',
            extra_files=(lab.HERE.parent/'indexed_create.py',),package_dir=package)
        signature = json.loads((output/'package.json').read_text())['Ext2Fsd.sys']
        if expected and signature.lower() != expected.lower(): raise ValueError('Wrong signed driver package')
        (output/'outside.sha256').write_text(outside_digest(output/'fixture.vhd'))
        with source.open('rb') as fixture:
            fixture.seek(1024**2+manifest['root']*manifest['bytes'])
            root_before = fixture.read(manifest['bytes'])
        acl_results = []
        for stage,phase in (('Mount','Initial'),('Restore','AfterRestart')):
            images.guest_launch()
            if not bounded_boot(stage,'whpx',output): raise RuntimeError('Unexpected indexed-create guest reboot')
            text = (output/f'{stage.lower()}-serial.log').read_text(errors='replace')
            if f'INDEXED_NATIVE_CREATE_READ_ACK {phase}' not in text: raise ValueError('Missing native indexed read acknowledgement')
            if stage == 'Mount' and 'INDEXED_NATIVE_CREATE_ACK' not in text: raise ValueError('Missing native indexed-create acknowledgement')
            if f'INDEXED_DRIVER_SHA256 {signature}' not in text: raise ValueError('Missing installed/running driver hash proof')
            acl_results.append(default_acl_ack(text,phase))
            assert_outside(output,phase)
            with (output/'fixture.vhd').open('rb') as fixture:
                fixture.seek(1024**2+manifest['root']*manifest['bytes'])
                if fixture.read(manifest['bytes']) != root_before: raise ValueError('Native operation changed the htree index')
        (output/'default-acl-native-results.json').write_text(json.dumps(acl_results,indent=2))
        def linux(path):
            value = path.resolve().as_posix()
            return '/mnt/'+value[0].lower()+value[2:]
        with (output/'linux-oracle.log').open('w') as log:
            subprocess.run(['wsl.exe','-d','Ubuntu','-u','root','--','python3',linux(lab.HERE.parent/'indexed_create.py'),
                'verify-guest',linux(output)],stdout=log,stderr=subprocess.STDOUT,check=True)
        result = dict(passed=True,driver_sha256=signature,source_fixture_sha256=manifest['fixture_sha256'],
            geometry=manifest['geometry'],native_create_write_fsync='passed',cold_native_read='passed',
            same_handle_enumeration_restart='passed',indexed_root_unchanged=True,linux_oracle='passed',
            inline_default_acl_read_enumeration_and_safe_refusal=True,
            gpt_surrounding_bytes_and_vhd_footer_preserved=True,
            resulting_partition_sha256=lab.fixture_digest(output/'fixture.vhd').hex())
        (output/'native-indexed-create-result.json').write_text(json.dumps(result,indent=2))
        print(f'Native indexed create/cold read/Linux checks passed: {output}',flush=True)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name',required=True)
    parser.add_argument('--fixture',required=True,type=Path)
    parser.add_argument('--package-dir',required=True,type=Path)
    parser.add_argument('--driver-sha256')
    args = parser.parse_args()
    run(args.run_name,args.fixture,args.package_dir,args.driver_sha256)
