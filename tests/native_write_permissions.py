"""Exercise native write access with real Windows user tokens and inspect Linux IDs."""
import argparse
import ctypes
import os
from pathlib import Path
import stat
import subprocess
import tempfile

APPEND = b"mapped Windows writer\n"
CREATED = b"created by mapped Windows user\n"
ROOT = b"created by elevated Windows root role\n"


def synced(path, contents, mode="xb"):
    with path.open(mode) as f:
        f.write(contents)
        f.flush()
        os.fsync(f.fileno())


def check_denied(operation, label):
    try:
        operation()
    except PermissionError:
        return
    raise ValueError(f"Unmapped user received write access to {label}")


def run(root, role):
    if os.name == "nt" and role in ("mapped", "unmapped", "admin"):
        enabled_admin = bool(ctypes.WinDLL("shell32").IsUserAnAdmin())
        print(f"{role} token enabled administrator={enabled_admin}", flush=True)
        if enabled_admin != (role == "admin"):
            raise ValueError(f"The Windows token does not have the requested {role} privilege")
    if role == "mapped":
        synced(root / "private/owner.txt", APPEND, "ab")
        synced(root / "private/mapped-file.bin", CREATED)
        (root / "private/mapped-dir").mkdir()
        synced(root / "private/mapped-dir/nested.bin", CREATED)
    elif role == "unmapped":
        check_denied(lambda: synced(root / "private/owner.txt", b"forbidden", "ab"), "owner file")
        check_denied(lambda: synced(root / "private/unmapped-file.bin", b"forbidden"), "private parent")
        check_denied(lambda: synced(root / "lost+found/unmapped-file.bin", b"forbidden"), "root parent")
    elif role == "admin":
        synced(root / "lost+found/root-created.bin", ROOT)
    else:
        verify(root)
    print(f"Native {role} write access checks passed.", flush=True)


def verify(root):
    if (root / "private/owner.txt").read_bytes() != b"owner\n" + APPEND:
        raise ValueError("Mapped append did not persist or an unmapped write changed it")
    for name in ("private/mapped-file.bin", "private/mapped-dir/nested.bin"):
        if (root / name).read_bytes() != CREATED: raise ValueError(f"Lost mapped creation {name}")
    if (root / "lost+found/root-created.bin").read_bytes() != ROOT:
        raise ValueError("Elevated root write did not persist")
    for name in ("private/unmapped-file.bin", "lost+found/unmapped-file.bin"):
        if (root / name).exists(): raise ValueError("Denied operation created a file")
    if os.name != "nt":
        for name, uid, gid, mode in (("private/mapped-file.bin",1000,1000,0o644),
                                    ("private/mapped-dir",1000,1000,0o755),
                                    ("private/mapped-dir/nested.bin",1000,1000,0o644),
                                    ("private/owner.txt",1000,1000,0o600),
                                    ("lost+found/root-created.bin",0,0,0o644)):
            info = (root / name).stat()
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid,gid,mode):
                raise ValueError(f"Wrong UID/GID/mode for {name}: {(info.st_uid,info.st_gid,oct(stat.S_IMODE(info.st_mode)))}")
        print("Linux verified numeric user and group ownership and POSIX modes.", flush=True)


def linux(vhd):
    if os.name == "nt" or not vhd.is_file() or vhd.stat().st_size != 69632512:
        raise ValueError("Expected the generated disposable permission-test VHD on Linux")
    with tempfile.TemporaryDirectory() as tmp:
        image, root = Path(tmp) / "permissions.raw", Path(tmp) / "mnt"
        with vhd.open("rb") as src, image.open("xb") as out:
            src.seek(1024**2)
            for i in range(64):
                block = src.read(1024**2)
                if len(block) != 1024**2: raise ValueError("Incomplete fixture")
                out.write(block)
        result = subprocess.run(["e2fsck","-fn",image], capture_output=True,text=True)
        print(result.stdout, end="")
        if result.returncode or "Fix?" in result.stdout + result.stderr:
            raise ValueError("The Windows result needs filesystem correction")
        root.mkdir()
        subprocess.run(["mount","-t","ext4","-o","loop,rw,noexec,nodev,nosuid",image,root], check=True)
        try:
            verify(root)
            synced(root / 'linux-after-mapped-windows', b'Linux accepted the native mapped-user result\n')
        finally:
            subprocess.run(["umount",root],check=True)
        subprocess.run(["e2fsck","-fn",image],check=True)
    print("Stock Linux accepted native user-mapped writes and root writes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role",choices=("mapped","unmapped","admin","verify","linux"))
    parser.add_argument("path",type=Path)
    args = parser.parse_args()
    if args.role == "linux": linux(args.path)
    else: run(args.path,args.role)
