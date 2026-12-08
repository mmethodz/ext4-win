"""Verify mapped-user writes in a private offline Windows guest."""
import argparse
import os
import re
import shutil
import struct

import qemu_lab as lab
from qemu_write_lab import bounded_boot, stage_media as stage_write_media


def stage_media(directory):
    stage_write_media(directory, {}, workload=lab.HERE / "Test-NativeWritePermissions.ps1",
                      extra_files=(lab.HERE.parent / "native_write_permissions.py",))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--refresh-payload", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", args.run_name):
        parser.error("Use a lowercase run name")
    directory = lab.LAB / "permission-runs" / args.run_name
    directory.mkdir(parents=True, exist_ok=True)
    lock = directory / "runner.lock"
    with lock.open("x") as f: f.write(str(os.getpid()))
    try:
        state = directory / "stage.txt"
        if not state.exists():
            shutil.copyfile(lab.FIRMWARE, directory / "uefi-vars.fd")
            lab.prepare_disks(directory)
            state.write_text("Mount")
        stage = state.read_text().strip()
        if (args.refresh_payload or not (directory / "updated.iso").exists()) and stage != "Complete":
            stage_media(directory)
        while stage != "Complete":
            if not bounded_boot(stage, "whpx", directory): raise RuntimeError("Unexpected guest reset")
            stage = {"Mount":"Restore", "Restore":"Complete"}[stage]
            state.write_text(stage)
        with (directory / "fixture.vhd").open("rb") as disk:
            disk.seek(1024**2 + 1024 + 96)
            if struct.unpack("<I", disk.read(4))[0] & 4: raise ValueError("Windows left recovery pending")
        print(f"Native Windows mapped, unmapped and elevated write permissions passed through cold reboot. {directory / 'fixture.vhd'}")
    finally:
        lock.unlink()


if __name__ == "__main__": main()
