"""Run the offline Windows driver lab using a user-mode QEMU process and Windows Hypervisor Platform."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

from lab_artifacts import dispose_run_images, run_guest_stopped, stop_owned_guest, validate_run_directory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT / "build"
VM = BUILD / "vm"
LAB = VM / "standalone"
QEMU = VM / "qemu"
MEDIA = BUILD / "downloads/windows-server-2025-evaluation-en-us.iso"
SYS = LAB / "system.qcow2"
ANSWER = LAB / "answer.iso"
FIRMWARE = LAB / "uefi-vars.fd"
PS = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
NAMED_IMAGES = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


@contextlib.contextmanager
def monitor(port, event_sink=None):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn, conn.makefile("rwb") as stream:
        if "QMP" not in json.loads(stream.readline()):
            raise RuntimeError("Unexpected monitor greeting")
        def call(command, args=None):
            stream.write(json.dumps({"execute": command, "arguments": args or {}}).encode() + b"\n")
            stream.flush()
            while True:
                reply = json.loads(stream.readline())
                if event_sink and "event" in reply: event_sink(reply)
                if "error" in reply: raise RuntimeError(reply["error"])
                if "return" in reply: return reply["return"]
        call("qmp_capabilities")
        yield call


def prepare(accepted):
    if not accepted: raise ValueError("The offline guest setup requires accepted evaluation terms")
    for path in (MEDIA, VM / "python.zip", BUILD / "tests/ext4-native.vhd",
                 QEMU / "qemu-system-x86_64.exe", QEMU / "share/edk2-x86_64-code.fd"):
        if not path.is_file(): raise FileNotFoundError(path)
    if any(p.exists() for p in (SYS, LAB / "fixture.vhd", ANSWER, FIRMWARE)): raise FileExistsError("Preexisting standalone VM artifacts")
    make_answer(ANSWER)
    subprocess.run([QEMU / "qemu-img.exe", "create", "-f", "qcow2", SYS, "48G"], check=True)
    shutil.copyfile(QEMU / "share/edk2-i386-vars.fd", FIRMWARE)
    prepare_disks(LAB)
    (LAB / "stage.txt").write_text("Setup")


def prepare_disks(directory, source=None):
    source = source or BUILD / "tests/ext4-native.vhd"
    if not source.is_file() or source.suffix.lower() != ".vhd" or source.stat().st_size != 69632512:
        raise ValueError("Expected the fixed fixture VHD from tests/make_fixture.py")
    expected = fixture_digest(source)
    shutil.copyfile(source, directory / "fixture.vhd")
    (directory / "fixture.sha256").write_text(expected.hex())
    with (directory / "spacer.raw").open("xb") as f: f.truncate(16 * 1024**2)


def make_answer(path, credential=None):
    payload = path.parent / "Ext4Lab"
    payload.mkdir(parents=True, exist_ok=True)
    shutil.copytree(VM / "package", payload / "package", dirs_exist_ok=True, ignore=shutil.ignore_patterns("*.pdb"))
    for source in (VM / "python.zip", VM / "guest-signing.cer", HERE / "Start-GuestTest.ps1",
                   HERE / "Test-MountedVolume.ps1", HERE.parent / "read_fixture.py"):
        shutil.copy2(source, payload)
    ps_env = os.environ.copy()
    ps_env["PSModulePath"] = str(PS.parent / "Modules")
    args = ["-CredentialFile", credential] if credential else []
    subprocess.run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", HERE / "New-AnswerMedia.ps1",
                    "-Destination", path, "-Payload", payload, *args], check=True, env=ps_env)


def drive(path, fmt, id, slot, optical=False, boot=None):
    path = path.as_posix().replace(",", ",,")
    file = f"if=none,id={id},file={path},format={fmt}"
    device = f"{'ide-cd' if optical else 'ide-hd'},drive={id},bus=ide.{slot}"
    if id == 'fixture': device += ',physical_block_size=4096,logical_block_size=512'
    if optical: file += ",media=cdrom,readonly=on"
    if boot is not None: device += f",bootindex={boot}"
    return ["-drive", file, "-device", device]


def fixture_digest(path):
    with path.open("rb") as stream:
        stream.seek(1024**2)
        digest = hashlib.sha256()
        for _ in range(64):
            block = stream.read(1024**2)
            if len(block) != 1024**2:
                raise ValueError(f"Incomplete ext4 fixture partition in {path.name}")
            digest.update(block)
    return digest.digest()


def boot(stage, accelerator, directory, *, on_started=None):
    installed = stage != "Setup"
    system_disk = SYS
    if installed:
        # Isolate tests from the shared installed base. The caller owns the
        # overlay lifecycle and may retain it with --keep-images.
        system_disk = directory / "driver-test.qcow2"
        if not system_disk.exists():
            subprocess.run([QEMU / "qemu-img.exe", "create", "-f", "qcow2", "-F", "qcow2",
                            "-b", SYS, system_disk], check=True)
    blank = SYS.stat().st_size < 512 * 1024**2
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    log = directory / f"{stage.lower()}-serial.log"
    offset = log.stat().st_size if log.exists() else 0
    cmd = [QEMU / "qemu-system-x86_64.exe", "-L", QEMU / "share", "-name", "Ext4Win-Lab",
           "-machine", "q35", "-accel", accelerator, "-cpu", "host" if accelerator == "whpx" else "max",
           "-smp", "2,cores=2", "-m", "4096", "-nic", "none",
           "-smbios", "type=1,manufacturer=ext4-win,product=Ext4Win-Lab",
           "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={(QEMU/'share/edk2-x86_64-code.fd').as_posix()}",
           "-drive", f"if=pflash,unit=1,format=raw,file={(directory/'uefi-vars.fd').as_posix()}",
           "-no-reboot", "-display", "none", "-chardev", f"file,id=uart,path={log.as_posix()},append=on",
           "-serial", "chardev:uart", "-monitor", "none",
           "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off", *drive(system_disk, "qcow2", "os", 0, boot=1)]
    if not installed:
        cmd += drive(MEDIA, "raw", "windows", 4, optical=True, boot=2)
    else:
        if stage == "Restore": cmd += drive(directory / "spacer.raw", "raw", "spacer", 1)
        cmd += drive(directory / "fixture.vhd", "vpc", "fixture", 3 if stage == "Restore" else 2)
    update = directory / "updated.iso"
    cmd += drive(update if update.is_file() else ANSWER, "raw", "answer", 5, optical=True)
    with (directory / f"{stage.lower()}-qemu.log").open("ab", buffering=0) as diagnostics:
        guest = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=diagnostics, stderr=diagnostics)
        try:
            if on_started is not None:
                on_started(guest)
            (directory / "monitor.json").write_text(json.dumps({"pid": guest.pid, "port": port, "stage": stage}))
        except BaseException:
            # The launch succeeded but ownership could not be recorded. Stop
            # only this exact Popen handle, never an unverified recorded PID.
            with contextlib.suppress(Exception):
                if guest.poll() is None:
                    guest.terminate()
                guest.wait(timeout=10)
            with contextlib.suppress(Exception):
                if guest.poll() is None:
                    guest.kill()
                    guest.wait(timeout=10)
            raise
        print(f"{stage} guest process {guest.pid}", flush=True)
        if not installed and blank:
            for attempt in range(10):
                time.sleep(1)
                if guest.poll() is not None: break
                try:
                    with monitor(port) as qmp:
                        qmp("send-key", {"keys": [{"type":"qcode", "data":"spc"}]})
                except (OSError, ValueError, RuntimeError): pass
        code = guest.wait()
    if code: raise RuntimeError(f"QEMU exited with {code}; see {stage.lower()}-qemu.log")
    expected = {"Setup":"READY_FOR_FIXTURE", "Mount":"READY_FOR_RENUMBER", "Restore":"COMPLETE"}[stage]
    with log.open("rb") as stream:
        stream.seek(offset)
        lines = stream.read().decode(errors="replace").splitlines()
    if f"EXT4LAB {expected}" in lines:
        return True
    if stage == "Setup" and not any("EXT4LAB FAILED" in line for line in lines) and SYS.stat().st_size >= 512 * 1024**2:
        return False  # Setup requested a reboot. Relaunch the guest against the same system disk.
    raise RuntimeError(f"The guest stopped before {expected}; see {log}")


def finish_named_images(directory, *, keep_images, never_started, guest_requested, owned_guests=()):
    """Finish only this named run, after its last fixture consumer has returned."""
    try:
        stopped = (all(guest.poll() is not None for guest in owned_guests) if owned_guests else
                   run_guest_stopped(directory, never_started=never_started))
        if not stopped and guest_requested:
            stopped = stop_owned_guest(directory, ('driver-test.qcow2', 'fixture.vhd'))
        if not stopped:
            report = {'policy': 'retained', 'status': 'blocked',
                      'reason': 'Guest shutdown could not be confirmed; all remaining images retained.'}
        else:
            report = dispose_run_images(directory, NAMED_IMAGES, keep_images=keep_images)
            report['status'] = 'complete'
    except Exception as error:
        report = {'policy': 'retained', 'status': 'blocked',
                  'reason': f'Image cleanup stopped safely: {error}'}
    try:
        (directory / 'images-cleanup.json').write_text(json.dumps(report, indent=2))
    except OSError as error:
        print(f'Could not save image cleanup record: {error}; result: {json.dumps(report)}')
    if report['status'] == 'blocked':
        print(report['reason'])
    elif keep_images:
        print('Kept named guest images (--keep-images).')
    else:
        print(f'Disposed {report["deleted_count"]} named guest images; logs and results retained.')
    return report


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--accept-evaluation-terms", action="store_true")
    arg.add_argument("--screen", action="store_true")
    arg.add_argument("--refresh-payload", action="store_true", help="use a fresh test-package DVD on the next boot")
    arg.add_argument("--run-name", help="test a new package in a separate guest overlay of the validated installation")
    arg.add_argument("--fixture", type=Path, help="select a generated fixture VHD for a named driver run")
    arg.add_argument("--keep-images", action="store_true", help="retain named-run images after checks or a stopped-guest failure")
    arg.add_argument("--accel", choices=["whpx", "tcg"], default="whpx")
    options = arg.parse_args()
    if options.fixture and not options.run_name:
        arg.error("--fixture requires a separate --run-name")
    directory = LAB
    if options.run_name:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", options.run_name):
            arg.error("Use a short lowercase run name containing letters, digits, underscores or hyphens")
        directory = LAB / "runs" / options.run_name
    state = directory / "stage.txt"
    if options.screen:
        with monitor(json.loads((directory / "monitor.json").read_text())["port"]) as qmp:
            qmp("screendump", {"filename": str(directory / "console.ppm")})
        return
    lock = directory / "runner.lock"
    directory.mkdir(parents=True, exist_ok=True)
    if options.run_name:
        validate_run_directory(directory)
    with lock.open("x") as f: f.write(str(os.getpid()))
    cleanup_eligible = False
    guest_requested = False
    owned_guests = []
    never_started = not (directory / 'monitor.json').exists() and not (directory / 'driver-test.qcow2').exists()
    result = {'status': 'failed', 'reason': 'Named run did not finish its read-only checks.'}

    def record_guest(guest):
        nonlocal guest_requested, never_started
        owned_guests.append(guest)
        guest_requested = True
        never_started = False

    try:
        if options.run_name:
            cleanup = directory / 'images-cleanup.json'
            if cleanup.exists():
                previous = json.loads(cleanup.read_text())
                if previous.get('policy') == 'dispose' and previous.get('status') == 'complete':
                    raise ValueError('This named run disposed its images; choose a fresh --run-name. Logs and results remain available.')
            if state.exists():
                current = state.read_text().strip()
                if current not in ('Mount', 'Restore', 'Complete'):
                    raise ValueError('The named run has an invalid resume stage; images were retained.')
                required = ['fixture.vhd', 'spacer.raw', 'uefi-vars.fd']
                if current in ('Restore', 'Complete'):
                    required += ['driver-test.qcow2', 'updated.iso']
                if any(not (directory / name).is_file() for name in required):
                    raise ValueError('Named-run images needed for resume are missing; choose a fresh --run-name.')
                if not run_guest_stopped(directory, never_started=never_started):
                    raise ValueError('Cannot resume a named run until its previous guest shutdown is confirmed.')
            elif any((directory / name).exists() for name in NAMED_IMAGES) or (directory / 'monitor.json').exists():
                raise ValueError('The named directory contains media without a resume stage; choose a fresh --run-name.')
        if not state.exists():
            if options.run_name:
                if (LAB / "stage.txt").read_text().strip() != "Complete":
                    raise ValueError("Finish the initial standalone guest test before creating another run")
                cleanup_eligible = True
                shutil.copyfile(FIRMWARE, directory / "uefi-vars.fd")
                prepare_disks(directory, options.fixture)
                state.write_text("Mount")
            else:
                prepare(options.accept_evaluation_terms)
        stage = state.read_text().strip()
        checksum = directory / "fixture.sha256"
        expected = bytes.fromhex(checksum.read_text()) if checksum.is_file() else fixture_digest(BUILD / "tests/ext4-native.vhd")
        if options.fixture and fixture_digest(options.fixture) != expected:
            raise ValueError("The selected fixture differs from this run's original volume")
        if options.run_name:
            cleanup_eligible = True
        update = directory / "updated.iso"
        if (options.refresh_payload or (options.run_name and not update.is_file())) and stage != "Complete":
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                iso = Path(tmp) / "updated.iso"
                make_answer(iso, ANSWER.with_suffix(".clixml"))
                iso.replace(update)
        while stage != "Complete":
            for attempt in range(5):
                if (boot(stage, options.accel, directory, on_started=record_guest) if options.run_name else
                    boot(stage, options.accel, directory)):
                    break
            else:
                raise RuntimeError("Windows Setup did not finish in five boots; inspect the guest console")
            stage = {"Setup":"Mount", "Mount":"Restore", "Restore":"Complete"}[stage]
            state.write_text(stage)
        actual = fixture_digest(directory / "fixture.vhd")
        result = {'status': 'passed' if actual == expected else 'failed',
                  'expected_fixture_sha256': expected.hex(), 'actual_fixture_sha256': actual.hex(),
                  'stage': stage}
        if actual != expected:
            raise RuntimeError("The read-only guest mount changed the ext4 partition")
        print("Windows kernel mount, permissions, reboot and read-only partition checks passed.")
    except BaseException as error:
        result['status'] = 'failed'
        result['reason'] = str(error)
        raise
    finally:
        try:
            if options.run_name and cleanup_eligible:
                result_file = directory / 'read-only-result.json'
                recorded = False
                try:
                    result_file.write_text(json.dumps(result, indent=2))
                    recorded = True
                except OSError as error:
                    # A full filesystem must not prevent reclaiming owned
                    # images after validation and confirmed guest shutdown.
                    print(f'Could not save read-only result before cleanup: {error}; result: {json.dumps(result)}')
                finish_named_images(directory, keep_images=options.keep_images,
                                    never_started=never_started, guest_requested=guest_requested,
                                    owned_guests=owned_guests)
                if not recorded:
                    try:
                        result_file.write_text(json.dumps(result, indent=2))
                    except OSError as error:
                        print(f'Could not save read-only result after cleanup: {error}')
        finally:
            lock.unlink()


if __name__ == "__main__":
    main()
