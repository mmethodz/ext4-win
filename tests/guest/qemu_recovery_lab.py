"""Recover a captured Linux crash journal in a private offline Windows guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

import qemu_lab as lab


def stage_media(directory, windows_journal=False):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        payload = Path(tmp) / "Ext4Lab"
        payload.mkdir()
        shutil.copytree(lab.VM / "package", payload / "package", ignore=shutil.ignore_patterns("*.pdb"))
        for source in (lab.VM / "python.zip", lab.VM / "guest-signing.cer",
                       lab.HERE / "Start-GuestTest.ps1", lab.HERE.parent / "native_recovery.py"):
            shutil.copyfile(source, payload / source.name)
        shutil.copyfile(lab.HERE / "Test-NativeRecovery.ps1", payload / "Test-MountedVolume.ps1")
        (payload / "native-recovery-options.json").write_text(json.dumps({"WindowsJournal": windows_journal}))
        iso = Path(tmp) / "updated.iso"
        env = os.environ.copy()
        env["PSModulePath"] = str(lab.PS.parent / "Modules")
        subprocess.run([lab.PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                        lab.HERE / "New-AnswerMedia.ps1", "-Destination", iso, "-Payload", payload,
                        "-CredentialFile", lab.ANSWER.with_suffix(".clixml")], check=True, env=env)
        iso.replace(directory / "updated.iso")


def inspect_windows_capture(folder):
    layout = json.loads((folder / 'active-layout.json').read_text())
    capture = folder / 'active-journal.vhd'
    if layout.get('case') != 'checkpoint-root' or layout['bytes'] != 4096 or not layout['commits']:
        raise ValueError('Expected a committed Windows namespace transaction interrupted before root checkpoint')
    if capture.stat().st_size != 69632512:
        raise ValueError('Expected the generated fixed VHD capture')
    with capture.open('rb') as disk:
        disk.seek(1024**2 + 1024 + 96)
        if not struct.unpack('<I', disk.read(4))[0] & 4:
            raise ValueError('The Windows input lacks needs-recovery')
        disk.seek(1024**2 + layout['journal'][0] * layout['bytes'] + 24)
        sequence, start = struct.unpack('>II', disk.read(8))
        if not start or sequence != layout['sequence'] or start != layout['start']:
            raise ValueError('The current Windows journal boundary differs from the capture record')
        for home in layout['commits']:
            disk.seek(1024**2 + home * layout['bytes'])
            if disk.read(12) != struct.pack('>III', 0xc03b3998, 2, sequence):
                raise ValueError('The captured journal has no matching commit header')
        disk.seek(1024**2 + layout['root'] * layout['bytes'])
        root = disk.read(layout['bytes'])
        offset = 0
        while offset < len(root):
            inode, length, name_length, _ = struct.unpack_from('<IHBB', root, offset)
            if length < 8 or offset + length > len(root) or name_length > length - 8:
                raise ValueError('The uncheckpointed root directory is malformed')
            if inode and root[offset + 8:offset + 8 + name_length] == b'windows-created.bin':
                raise ValueError('The target file is already present in the raw directory')
            offset += length
    return layout, capture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--capture", type=Path, default=lab.BUILD / "tests/linux-rename")
    parser.add_argument("--refresh-payload", action="store_true")
    parser.add_argument("--windows-capture", type=Path, help="recover a real Windows checkpoint-root capture")
    parser.add_argument("--inspect-capture", action="store_true", help="validate capture provenance and raw directory without booting")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", args.run_name):
        parser.error("Use a lowercase run name")
    if args.windows_capture:
        layout, capture = inspect_windows_capture(args.windows_capture)
        if args.inspect_capture:
            print(f"Windows input SHA-256 {lab.fixture_digest(capture).hex()}, writer {layout.get('driver_sha256')}; committed file absent from raw root.")
            return
        if not re.fullmatch(r'[0-9a-f]{64}', layout.get('driver_sha256', '')):
            raise ValueError('The native capture must record its signed writer driver hash')
    else:
        if args.inspect_capture: parser.error("--inspect-capture requires --windows-capture")
        layout = json.loads((args.capture / "layout.json").read_text())
        if layout["scenario"] != "rename" or layout["bytes"] != 4096:
            raise ValueError("This native workload needs the 4 KiB Linux rename crash capture")
    directory = lab.LAB / "recovery-runs" / args.run_name
    directory.mkdir(parents=True, exist_ok=True)
    lock = directory / "runner.lock"
    with lock.open("x") as f: f.write(str(os.getpid()))
    try:
        state = directory / "stage.txt"
        if not state.exists():
            if args.windows_capture:
                shutil.copyfile(lab.FIRMWARE, directory / "uefi-vars.fd")
                lab.prepare_disks(directory, capture)
                origin = {'capture': str(args.windows_capture.resolve()),
                          'input_partition_sha256': lab.fixture_digest(capture).hex(),
                          'writer_sha256': layout.get('driver_sha256'),
                          'reader_sha256': hashlib.sha256((lab.VM / 'package/Ext2Fsd.sys').read_bytes()).hexdigest(),
                          'sequence': layout['sequence'], 'start': layout['start'],
                          'raw_directory_contains_created_file': False}
                (directory / 'windows-input.json').write_text(json.dumps(origin, indent=2))
                state.write_text('Mount')
            else:
                prepare_linux_input(args.capture, layout, directory, state)
        stage = state.read_text().strip()
        if (args.refresh_payload or not (directory / "updated.iso").exists()) and stage != "Complete":
            stage_media(directory, bool(args.windows_capture))
        while stage != "Complete":
            if not lab.boot(stage, "whpx", directory): raise RuntimeError("Unexpected guest reset")
            stage = {"Mount":"Restore", "Restore":"Complete"}[stage]
            state.write_text(stage)
        with (directory / "fixture.vhd").open("rb") as disk:
            disk.seek(1024**2 + 1024 + 96)
            if struct.unpack("<I", disk.read(4))[0] & 4: raise ValueError("Windows left recovery pending")
        if args.windows_capture:
            origin = json.loads((directory / 'windows-input.json').read_text())
            if lab.fixture_digest(capture).hex() != origin['input_partition_sha256']:
                raise ValueError('The original Windows crash capture changed during the recovery test')
        source = 'Windows' if args.windows_capture else 'Linux'
        print(f"Windows recovered {source}'s nonempty journal and verified its native append after reboot. {directory / 'fixture.vhd'}")
    finally:
        lock.unlink()


def prepare_linux_input(capture, layout, directory, state):
    crash = capture / "crash.raw"
    if crash.stat().st_size != 64 * 1024**2: raise ValueError("Unexpected Linux crash fixture size")
    with crash.open("rb") as f:
        f.seek(1024 + 96)
        if not struct.unpack("<I", f.read(4))[0] & 4: raise ValueError("Linux input lacks needs-recovery")
        f.seek(layout["journal"][0] * layout["bytes"] + 28)
        if not struct.unpack(">I", f.read(4))[0]: raise ValueError("Linux journal is empty")
    shutil.copyfile(lab.FIRMWARE, directory / "uefi-vars.fd")
    lab.prepare_disks(directory)
    with (directory / "fixture.vhd").open("r+b") as disk, crash.open("rb") as source:
        disk.seek(1024**2)
        shutil.copyfileobj(source, disk)
    (directory / "linux-input.sha256").write_text(lab.fixture_digest(directory / "fixture.vhd").hex())
    state.write_text("Mount")


if __name__ == "__main__": main()
