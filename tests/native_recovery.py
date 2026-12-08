"""Verify native kernel recovery of a Linux rename transaction and Windows writes."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import stat
import tempfile

LINUX = b"committed by Linux JBD2\n"
OWNER = b"owner\n"
APPEND = b"Windows after Linux journal replay\n"
WINDOWS_OWNER = OWNER + b"Windows native ext4 append\n"
WINDOWS_APPEND = b"Windows after native journal replay\n"


def verify(root, written, windows_journal=False):
    if windows_journal:
        if (root / "windows-created.bin").read_bytes() != (WINDOWS_APPEND if written else b""):
            raise ValueError("Windows did not recover its committed create and native append")
        if (root / "group.txt").read_bytes() != b"native direct data".ljust(4096, b"!"):
            raise ValueError("Journal recovery lost the earlier acknowledged direct write")
    elif (root / "linux-renamed").read_bytes() != LINUX or (root / "linux-committed").exists():
        raise ValueError("Windows did not recover Linux's committed rename")
    expected_owner = WINDOWS_OWNER if windows_journal else OWNER + (APPEND if written else b"")
    if (root / "private/owner.txt").read_bytes() != expected_owner:
        raise ValueError("Native Windows append did not persist")
    expected = hashlib.sha256(bytes(range(256)) * 32768).digest()
    for name in ("payload.bin", "alias.bin"):
        if hashlib.sha256((root / name).read_bytes()).digest() != expected:
            raise ValueError("Journal recovery or append changed unrelated file data")
    if os.name != "nt":
        owner = (root / "private/owner.txt").stat()
        if (owner.st_uid, owner.st_gid, stat.S_IMODE(owner.st_mode)) != (1000, 1000, 0o600):
            raise ValueError("Native append changed Linux inode ownership or mode")
        if not os.path.samefile(root / "payload.bin", root / "alias.bin"):
            raise ValueError("Native recovery lost the original hard-link identity")
        if windows_journal:
            created = (root / "windows-created.bin").stat()
            if (created.st_uid, created.st_gid, stat.S_IMODE(created.st_mode)) != (0, 0, 0o644):
                raise ValueError("Native create recovery changed its owner or mode")
            group = (root / "group.txt").stat()
            if (group.st_uid, group.st_gid, stat.S_IMODE(group.st_mode)) != (2000, 1000, 0o640):
                raise ValueError("Journal recovery changed the direct-write inode identity")
    print("Recovered native create and preserved fixture contents verified." if windows_journal else
          "Recovered Linux rename and expected owner contents verified.", flush=True)


def run(root, write, windows_journal=False):
    verify(root, not write, windows_journal)
    if write:
        path = root / ("windows-created.bin" if windows_journal else "private/owner.txt")
        with path.open("ab") as f:
            f.write(WINDOWS_APPEND if windows_journal else APPEND)
            f.flush()
            os.fsync(f.fileno())
        verify(root, True, windows_journal)


def linux(vhd, windows_journal=False):
    if os.name == "nt" or not vhd.is_file() or vhd.stat().st_size != 69632512:
        raise ValueError("Expected the generated disposable recovery VHD on Linux")
    with tempfile.TemporaryDirectory() as tmp:
        image, root = Path(tmp) / "recovered.raw", Path(tmp) / "mnt"
        with vhd.open("rb") as src, image.open("xb") as out:
            src.seek(1024**2)
            for i in range(64):
                b = src.read(1024**2)
                if len(b) != 1024**2: raise ValueError("Incomplete fixture")
                out.write(b)
        check = subprocess.run(["e2fsck", "-fn", image], capture_output=True, text=True)
        print(check.stdout, end="")
        print(check.stderr, end="")
        diagnostics = check.stdout + check.stderr
        if check.returncode or "Fix?" in diagnostics or "WARNING" in diagnostics:
            raise ValueError("The clean Windows result still needs filesystem corrections")
        root.mkdir()
        subprocess.run(["mount", "-t", "ext4", "-o", "loop,rw,noexec,nodev,nosuid", image, root], check=True)
        try:
            verify(root, True, windows_journal)
            with (root / "linux-after-windows-recovery").open("xb") as f:
                f.write(b"Linux accepted Windows mount recovery\n")
                f.flush()
                os.fsync(f.fileno())
        finally:
            subprocess.run(["umount", root], check=True)
        subprocess.run(["e2fsck", "-fn", image], check=True)
    print("Stock Linux accepted Windows journal recovery and native append.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("write", "verify", "linux"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--windows-journal", action="store_true")
    args = parser.parse_args()
    if args.step == "linux": linux(args.path, args.windows_journal)
    else: run(args.path, args.step == "write", args.windows_journal)
