"""Check authorized native reads against the known VHD fixture in a Windows guest."""
import argparse
import ctypes as C
import hashlib
import mmap
from pathlib import Path
import time

MARKER = b"ext4-win-test-v1\n"
PATTERN = bytes(range(256)) * 16
SIZE = 8 * 1024**2


def check_token(role, split=False):
    enabled_admin = bool(C.WinDLL("shell32").IsUserAnAdmin())
    kernel = C.WinDLL("kernel32", use_last_error=True)
    advapi = C.WinDLL("advapi32", use_last_error=True)
    token = C.c_void_p()
    if not advapi.OpenProcessToken(C.c_void_p(-1), 8, C.byref(token)):
        raise C.WinError(C.get_last_error())
    elevation, length = C.c_uint32(), C.c_uint32()
    try:
        if not advapi.GetTokenInformation(token, 18, C.byref(elevation), 4, C.byref(length)):
            raise C.WinError(C.get_last_error())
    finally:
        kernel.CloseHandle(token)
    print(f"{role} token: Administrators membership enabled={enabled_admin}, elevation type={elevation.value}", flush=True)
    if enabled_admin != (role == "admin"):
        raise ValueError(f"The Windows token does not have the requested {role} privilege level")
    if split and elevation.value != 3:  # TokenElevationTypeLimited
        raise ValueError("Expected the limited half of a split administrator token")


def direct_read(path, offset):
    kernel = C.WinDLL("kernel32", use_last_error=True)
    pointer, dword, size = C.c_void_p, C.c_uint32, C.c_size_t
    def api(name, result, *args):
        fn = getattr(kernel, name)
        fn.restype, fn.argtypes = result, args
        return fn
    open_file = api("CreateFileW", pointer, C.c_wchar_p, dword, dword, pointer, dword, dword, pointer)
    close = api("CloseHandle", C.c_int, pointer)
    alloc = api("VirtualAlloc", pointer, pointer, size, dword, dword)
    free = api("VirtualFree", C.c_int, pointer, size, dword)
    seek = api("SetFilePointerEx", C.c_int, pointer, C.c_int64, pointer, dword)
    read = api("ReadFile", C.c_int, pointer, pointer, dword, pointer, pointer)
    handle = open_file(str(path), 0x80000000, 7, None, 3, 0x20000000, None)
    if handle == pointer(-1).value: raise C.WinError(C.get_last_error())
    try:
        storage = alloc(None, 4096, 0x3000, 4)
        if not storage: raise C.WinError(C.get_last_error())
        try:
            used = dword()
            if not seek(handle, offset, None, 0) or not read(handle, storage, 4096, C.byref(used), None):
                raise C.WinError(C.get_last_error())
            return C.string_at(storage, used.value)
        finally:
            free(storage, 0, 0x8000)
    finally:
        close(handle)


def check_public_reads(root):
    if (root / "ext4-win-fixture").read_bytes() != MARKER:
        raise ValueError("Expected the ext4-win test fixture.")
    source = root / "payload.bin"
    expected = hashlib.sha256(PATTERN * (SIZE // len(PATTERN))).digest()
    with source.open("rb") as cached, (root / "alias.bin").open("rb") as alias:
        if hashlib.file_digest(cached, "sha256").digest() != expected:
            raise ValueError("Buffered read returned different file data.")
        with mmap.mmap(alias.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            for offset in (0, SIZE - 4096, 2 * 1024**2):
                if mapped[offset:offset + 4096] != PATTERN or direct_read(source, offset) != PATTERN:
                    raise ValueError(f"Different mapped or direct data at offset {offset}")


def check_permissions(root, role):
    for name, value in [("private/owner.txt", b"owner\n"), ("group.txt", b"group\n")]:
        try:
            data = (root / name).read_bytes()
        except PermissionError:
            if role != "unmapped": raise
        else:
            if role == "unmapped" or data != value:
                raise ValueError(f"Unexpected access or data for {name} as {role}")
    try:
        list((root / "lost+found").iterdir())
    except PermissionError:
        if role == "admin": raise
    else:
        if role != "admin": raise ValueError("Limited token listed a root-only directory")


def check_read_only(root):
    kernel = C.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.restype = C.c_void_p
    open_file.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32, C.c_void_p, C.c_uint32, C.c_uint32, C.c_void_p]
    kernel.CloseHandle.argtypes = [C.c_void_p]
    for path, disposition in ((root / "payload.bin", 3), (root / "write-probe.tmp", 1)):
        handle = open_file(str(path), 0x40000000, 7, None, disposition, 0x80, None)
        if handle != C.c_void_p(-1).value:
            kernel.CloseHandle(handle)
            raise ValueError(f"Read-only mount accepted write access on {path.name}")
        error = C.get_last_error()
        if error not in (5, 19):  # access denied or media write protected
            raise C.WinError(error)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("root", type=Path)
    args.add_argument("--role", required=True, choices=["admin", "mapped", "unmapped"])
    args.add_argument("--split-token", action="store_true")
    args.add_argument("--read-only", action="store_true", help="also verify that existing writes and creates are rejected")
    options = args.parse_args()
    check_token(options.role, options.split_token)
    if options.split_token:
        timeout = time.monotonic() + 120
        while not (options.root / "ext4-win-fixture").exists() and time.monotonic() < timeout:
            time.sleep(1)
    check_public_reads(options.root)
    check_permissions(options.root, options.role)
    if options.read_only:
        check_read_only(options.root)
        print("Read-only ext4 rejected a write handle and a new file.")
    print(f"Buffered, mapped, aligned direct, hard-link and {options.role} access checks passed.")
