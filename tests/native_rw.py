"""Exercise ordinary file APIs and verify their ext4 result on stock Linux."""
import argparse
import ctypes as C
import hashlib
import mmap
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import sys

MARKER = b"ext4-win-test-v1\n"
PATTERN = bytes(range(256)) * 32768
OWNER = b"owner\nWindows native ext4 append\n"
PATCH = b"Windows buffered overwrite\n"
DIRECT = b"native direct data".ljust(4096, b"!")
MAPPED = b"Windows mapped write\n"
NEW = bytes(range(251)) * 91
GROWTH = bytes(range(253)) * 777


def truncated_data():
    value = bytearray(GROWTH[:51207])
    value.extend(bytes(98307 - len(value)))
    value[65553:65553 + len(PATCH)] = PATCH
    return bytes(value)


def gap_data():
    value = bytearray(12305 + len(PATCH))
    value[:6] = b'prefix'
    value[100:110] = b'same-block'
    value[12305:] = PATCH
    return bytes(value)


def growth_names():
    return [f'file-{index:03d}-' + 'x' * 180 + '.txt' for index in range(96)]


def case_collisions(root):
    values = {'CaseTwin': b'upper file\n', 'casetwin': b'lower file\n',
              'CaseParent/child.txt': b'upper directory\n', 'caseparent/child.txt': b'lower directory\n'}
    for name in tuple(values) * 2:
        if (root / name).read_bytes() != values[name]:
            raise ValueError(f'Exact Linux case lookup returned different bytes for {name}')
    if os.name == 'nt':
        kernel = C.WinDLL('kernel32', use_last_error=True)
        kernel.CreateFileW.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32, C.c_void_p, C.c_uint32, C.c_uint32, C.c_void_p]
        kernel.CreateFileW.restype = C.c_void_p
        kernel.CloseHandle.argtypes = [C.c_void_p]
        for name in ('CASETWIN', 'CASEPARENT/child.txt'):
            handle = kernel.CreateFileW(str(root / name), 0x80000000, 7, None, 3, 0, None)
            if handle != C.c_void_p(-1).value:
                kernel.CloseHandle(handle)
                raise ValueError(f'An ambiguous case lookup selected a Linux inode for {name}')
            if C.get_last_error() not in (80, 183):
                raise C.WinError(C.get_last_error())
    print('Exact case-distinct files and parent directories kept separate identities.', flush=True)


def expected(mapped):
    value = bytearray(PATTERN)
    value[713:713 + len(PATCH)] = PATCH
    value[8192:12288] = DIRECT
    return bytes(value)


def expected_group(mapped):
    value = bytearray(DIRECT)
    if mapped:
        value[512:512 + len(MAPPED)] = MAPPED
    return bytes(value)


def fixture(root):
    if (root / "ext4-win-fixture").read_bytes() != MARKER:
        raise ValueError("Expected the generated disposable ext4 fixture")


def direct_write(path, offset, data=DIRECT):
    if len(data) != 4096:
        raise ValueError('The direct-write probe requires one aligned 4 KiB block')
    kernel = C.WinDLL("kernel32", use_last_error=True)
    def api(name, result, *args):
        fn = getattr(kernel, name)
        fn.restype, fn.argtypes = result, args
        return fn
    ptr, u32 = C.c_void_p, C.c_uint32
    create = api("CreateFileW", ptr, C.c_wchar_p, u32, u32, ptr, u32, u32, ptr)
    alloc = api("VirtualAlloc", ptr, ptr, C.c_size_t, u32, u32)
    free = api("VirtualFree", C.c_int, ptr, C.c_size_t, u32)
    seek = api("SetFilePointerEx", C.c_int, ptr, C.c_int64, ptr, u32)
    write = api("WriteFile", C.c_int, ptr, ptr, u32, ptr, ptr)
    flush = api("FlushFileBuffers", C.c_int, ptr)
    close = api("CloseHandle", C.c_int, ptr)
    handle = create(str(path), 0x40000000, 7, None, 3, 0x20000000 | 0x80000000, None)
    if handle == ptr(-1).value:
        raise C.WinError(C.get_last_error())
    memory = None
    try:
        memory = alloc(None, 4096, 0x3000, 4)
        if not memory:
            raise C.WinError(C.get_last_error())
        C.memmove(memory, data, len(data))
        used = u32()
        if not seek(handle, offset, None, 0) or not write(handle, memory, 4096, C.byref(used), None):
            raise C.WinError(C.get_last_error())
        if used.value != 4096 or not flush(handle):
            raise ValueError("Direct write or flush failed")
    finally:
        if memory:
            free(memory, 0, 0x8000)
        close(handle)


def mapped_write_refusal(path):
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32, C.c_void_p, C.c_uint32, C.c_uint32, C.c_void_p]
    kernel.CreateFileW.restype = C.c_void_p
    kernel.WriteFile.argtypes = [C.c_void_p, C.c_void_p, C.c_uint32, C.c_void_p, C.c_void_p]
    kernel.CloseHandle.argtypes = [C.c_void_p]
    with path.open('rb', buffering=0) as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as view:
        if view[:6] != b'owner\n':
            raise ValueError('Unexpected mapped owner data')
        handle = kernel.CreateFileW(str(path), 0x40000000, 7, None, 3, 0, None)
        if handle == C.c_void_p(-1).value:
            error = C.get_last_error()
        else:
            try:
                used = C.c_uint32()
                data = C.create_string_buffer(b'o')
                if kernel.WriteFile(handle, data, 1, C.byref(used), None):
                    raise ValueError('A write succeeded while the file had an active mapped view')
                error = C.get_last_error()
            finally:
                kernel.CloseHandle(handle)
        if error != 1224:
            raise C.WinError(error)
    print('Active read-only mapping blocked the conflicting write.', flush=True)


def reserve_workload(root):
    import msvcrt
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.SetFileInformationByHandle.argtypes = [C.c_void_p, C.c_int, C.c_void_p, C.c_uint32]
    kernel.GetFileInformationByHandleEx.argtypes = [C.c_void_p, C.c_int, C.c_void_p, C.c_uint32]
    class Standard(C.Structure):
        _fields_ = [('allocation', C.c_int64), ('eof', C.c_int64), ('links', C.c_uint32),
                    ('delete', C.c_ubyte), ('directory', C.c_ubyte)]
    with (root / 'windows-reserved.bin').open('x+b', buffering=0) as stream:
        handle = msvcrt.get_osfhandle(stream.fileno())
        allocation = C.c_int64(131072)
        if not kernel.SetFileInformationByHandle(handle, 5, C.byref(allocation), C.sizeof(allocation)):
            raise C.WinError(C.get_last_error())
        if stream.seek(0, 2) != 0:
            raise ValueError('Reserving allocation changed the empty file EOF')
        stream.seek(4096)
        stream.write(PATCH)
        os.fsync(stream.fileno())
        before, after = Standard(), Standard()
        if not kernel.GetFileInformationByHandleEx(handle, 1, C.byref(before), C.sizeof(before)):
            raise C.WinError(C.get_last_error())
        if before.allocation < 131072 or before.eof != 4096 + len(PATCH):
            raise ValueError('The unwritten reservation was lost during the partial file write')
        allocation.value = 67108864
        if kernel.SetFileInformationByHandle(handle, 5, C.byref(allocation), C.sizeof(allocation)):
            raise ValueError('A whole-volume allocation succeeded despite existing allocated files')
        if C.get_last_error() != 112:
            raise C.WinError(C.get_last_error())
        if not kernel.GetFileInformationByHandleEx(handle, 1, C.byref(after), C.sizeof(after)):
            raise C.WinError(C.get_last_error())
        if (before.allocation, before.eof) != (after.allocation, after.eof):
            raise ValueError('Failed allocation changed the file allocation or EOF')
    with (root / 'windows-gap.bin').open('x+b', buffering=0) as stream:
        stream.write(b'prefix')
        stream.seek(100)
        stream.write(b'same-block')
        stream.seek(12305)
        stream.write(PATCH)
        os.fsync(stream.fileno())


def write_workload(root, full, mapped, aliases, allocation=False, rename=False, truncate=False, directory=False, reserve=False, unlink=False, directory_growth=False, unicode_names=False, cases=False):
    fixture(root)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from native_alias_access import run as check_alias_access
    check_alias_access(root)
    if (root / "payload.bin").read_bytes() != PATTERN or (root / "private/owner.txt").read_bytes() != b"owner\n":
        raise ValueError("The write workload requires a fresh fixture")
    if not mapped:
        mapped_write_refusal(root / 'private/owner.txt')
    with (root / 'private/owner.txt').open('rb', buffering=0) as reader:
        if reader.read() != b'owner\n':
            raise ValueError('Unexpected initial owner data')
        with (root / "private/owner.txt").open("ab") as stream:
            stream.write(OWNER[6:])
            stream.flush()
            os.fsync(stream.fileno())
        reader.seek(0)
        if reader.read() != OWNER:
            raise ValueError('A warm buffered file handle returned stale bytes after append')
    direct_write(root / "group.txt", 0)
    if aliases:
        with (root / "payload.bin").open("r+b") as stream:
            stream.seek(713)
            stream.write(PATCH)
            stream.flush()
            os.fsync(stream.fileno())
        # Warm the alias before direct I/O so stale alias caches are observable.
        with (root / "alias.bin").open("rb", buffering=0) as alias:
            alias.seek(8192)
            if alias.read(4096) != PATTERN[8192:12288]:
                raise ValueError("Unexpected initial hard-link data")
            direct_write(root / "payload.bin", 8192)
            alias.seek(8192)
            if alias.read(4096) != DIRECT:
                raise ValueError("Direct write left the hard-link cache stale")
    if aliases:
        from native_alias_writes import run as check_alias_writes
        check_alias_writes(root)
    if mapped:
        print('Testing a writable mapping with two file handles.', flush=True)
        with (root / "group.txt").open("r+b") as stream, (root / 'group.txt').open('rb', buffering=0) as reader:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE) as view:
                view[512:512 + len(MAPPED)] = MAPPED
                with mmap.mmap(reader.fileno(), 0, access=mmap.ACCESS_READ) as other:
                    if reader.read() != expected_group(True) or other[:] != expected_group(True):
                        raise ValueError('Another handle or mapping missed a shared mapped write')
                print('Flushing the mapped bytes through the file handle.', flush=True)
                os.fsync(stream.fileno())
                view.flush()
                reader.close()
                stream.close()
                ctl = Path(__file__).resolve().parent / 'package/ext4ctl.exe'
                result = subprocess.run([ctl, 'unmount', root.drive], capture_output=True, text=True)
                print(result.stdout + result.stderr, flush=True)
                if result.returncode == 0:
                    raise ValueError('The volume dismounted with an active writable mapping and closed file handles')
        print('Mapped writes, file flush and busy dismount checks passed.', flush=True)
        from native_singlelink_cache import run as check_singlelink_cache
        check_singlelink_cache(root)
    if full:
        directory = root / "windows-native"
        directory.mkdir()
        source = directory / "created.bin"
        with source.open("xb") as stream:
            stream.write(NEW)
            stream.flush()
            os.fsync(stream.fileno())
        source.rename(directory / "renamed.bin")
        (directory / "hardlink.bin").hardlink_to(directory / "renamed.bin")
        with (directory / "truncate.bin").open("xb") as stream:
            stream.write(NEW)
            stream.truncate(113)
            stream.flush()
            os.fsync(stream.fileno())
        deleted = directory / "deleted.bin"
        deleted.write_bytes(b"removed")
        deleted.unlink()
    if allocation:
        path = root / 'windows-created.bin'
        with path.open('xb') as stream:
            for offset in range(0, len(GROWTH), 16384):
                stream.write(GROWTH[offset:offset + 16384])
            stream.flush()
            os.fsync(stream.fileno())
        if rename:
            path.rename(root / 'windows-renamed.bin')
    if truncate:
        path = root / 'windows-truncated.bin'
        with path.open('w+b') as stream:
            stream.write(GROWTH)
            stream.flush()
            os.fsync(stream.fileno())
            stream.truncate(51207)
            stream.flush()
            os.fsync(stream.fileno())
            stream.truncate(98307)
            stream.seek(65553)
            stream.write(PATCH)
            stream.flush()
            os.fsync(stream.fileno())
        with (root / 'windows-regrown.bin').open('w+b') as stream:
            stream.write(GROWTH[:32768])
            stream.flush()
            os.fsync(stream.fileno())
            stream.truncate(0)
            stream.seek(0)
            stream.write(GROWTH[:91001])
            stream.flush()
            os.fsync(stream.fileno())
    if directory:
        folder = root / 'windows-directory'
        folder.mkdir()
        if list(folder.iterdir()):
            raise ValueError('A newly created directory contains unexpected entries')
        with (folder / 'child.bin').open('xb') as stream:
            stream.write(NEW)
            stream.flush()
            os.fsync(stream.fileno())
        (folder / 'nested').mkdir()
    if reserve:
        reserve_workload(root)
    if unlink:
        path = root / 'windows-deleted.bin'
        with path.open('xb') as stream:
            stream.write(NEW)
            stream.flush()
            os.fsync(stream.fileno())
        path.unlink()
        empty = root / 'windows-removed-directory'
        empty.mkdir()
        empty.rmdir()
    if directory_growth:
        folder = root / 'windows-many'
        folder.mkdir()
        for name in growth_names():
            with (folder / name).open('xb'):
                pass
    if unicode_names:
        folder = root / 'Mäkinen-日本-😀'
        folder.mkdir()
        source = folder / 'Mäkinen-日本-😀.txt'
        with source.open('xb') as stream:
            stream.write(NEW)
            stream.flush()
            os.fsync(stream.fileno())
        if (folder / 'MÄKINEN-日本-😀.txt').read_bytes() != NEW:
            raise ValueError('Windows case-insensitive Unicode lookup failed')
        source.rename(folder / 'päivitetty-更新-🚀.txt')
        removed = folder / 'poistettu-削除-😀.txt'
        with removed.open('xb'):
            pass
        removed.unlink()
    verify(root, full, mapped, aliases, allocation, rename, truncate, directory, reserve, unlink, directory_growth, unicode_names, cases)
    print("Windows native file writes and immediate reads passed.", flush=True)


def verify(root, full, mapped, aliases, allocation=False, rename=False, truncate=False, directory=False, reserve=False, unlink=False, directory_growth=False, unicode_names=False, cases=False):
    fixture(root)
    if cases:
        case_collisions(root)
    value = expected(mapped) if aliases else PATTERN
    for name in ("payload.bin", "alias.bin"):
        if hashlib.sha256((root / name).read_bytes()).digest() != hashlib.sha256(value).digest():
            raise ValueError(f"Different data in {name}")
    if (root / "private/owner.txt").read_bytes() != OWNER:
        raise ValueError("Appended data or inode size did not persist")
    if (root / "group.txt").read_bytes() != expected_group(mapped):
        raise ValueError("Direct file data or size did not persist")
    if allocation:
        path = root / ('windows-renamed.bin' if rename else 'windows-created.bin')
        if path.read_bytes() != GROWTH:
            raise ValueError('Newly allocated file or its growth did not persist')
        if rename and (root / 'windows-created.bin').exists():
            raise ValueError('Rename left the old directory entry')
    if truncate:
        if (root / 'windows-truncated.bin').read_bytes() != truncated_data():
            raise ValueError('Partial-block shrink, sparse extension or a hole write returned different bytes')
        if (root / 'windows-regrown.bin').read_bytes() != GROWTH[:91001]:
            raise ValueError('Truncate to zero and subsequent allocation returned different bytes')
    if directory:
        folder = root / 'windows-directory'
        if (folder / 'child.bin').read_bytes() != NEW or not (folder / 'nested').is_dir() or list((folder / 'nested').iterdir()):
            raise ValueError('Native directory creation or a nested file did not persist')
    if reserve and (root / 'windows-reserved.bin').read_bytes() != bytes(4096) + PATCH:
        raise ValueError('Reserved unwritten data was exposed or a failed allocation changed its bytes')
    if reserve:
        actual, expected_gap = (root / 'windows-gap.bin').read_bytes(), gap_data()
        if actual != expected_gap:
            differences = [i for i, (a, b) in enumerate(zip(actual, expected_gap)) if a != b]
            raise ValueError(f'Gap read length {len(actual)}, expected {len(expected_gap)}, first differing offsets {differences[:12]}')
        if os.name == 'nt':
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from native_sparse_reads import check as check_sparse_reads
            check_sparse_reads(root / 'windows-gap.bin', expected_gap)
        with (root / 'windows-gap.bin').open('rb', buffering=0) as source:
            source.seek(5000)
            if source.read(700) != bytes(700):
                raise ValueError('A read starting inside a sparse hole returned allocated data')
            with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as view:
                if view[4500:5500] != bytes(1000) or view[12305:] != PATCH:
                    raise ValueError('A sparse mapped read lost a hole or the following initialized extent')
    if unlink and ((root / 'windows-deleted.bin').exists() or (root / 'windows-removed-directory').exists()):
        raise ValueError('A removed file or empty directory remained in the namespace')
    if directory_growth:
        folder = root / 'windows-many'
        if sorted(p.name for p in folder.iterdir()) != growth_names() or any((folder / name).read_bytes() for name in growth_names()):
            raise ValueError('Directory growth lost entries or changed empty file data')
    if unicode_names:
        folder = root / 'Mäkinen-日本-😀'
        if [p.name for p in folder.iterdir()] != ['päivitetty-更新-🚀.txt'] or (folder / 'päivitetty-更新-🚀.txt').read_bytes() != NEW:
            raise ValueError('Unicode filename bytes or contents changed at handoff')
    if full:
        directory = root / "windows-native"
        for name in ("renamed.bin", "hardlink.bin"):
            if (directory / name).read_bytes() != NEW:
                raise ValueError(f"Different newly allocated data in {name}")
        if (directory / "truncate.bin").read_bytes() != NEW[:113] or (directory / "deleted.bin").exists():
            raise ValueError("Truncate or deletion did not persist")
    if os.name != "nt":
        if not os.path.samefile(root / "payload.bin", root / "alias.bin"):
            raise ValueError("The original hard link lost its inode identity")
        owner = (root / "private/owner.txt").stat()
        if (owner.st_uid, owner.st_gid, stat.S_IMODE(owner.st_mode)) != (1000, 1000, 0o600):
            raise ValueError("Windows changed the Linux owner or mode")
        if full and not os.path.samefile(root / "windows-native/renamed.bin", root / "windows-native/hardlink.bin"):
            raise ValueError("New hard links have different inode identities")
        group = (root / 'group.txt').stat()
        if (group.st_uid, group.st_gid, stat.S_IMODE(group.st_mode)) != (2000, 1000, 0o640):
            raise ValueError('Direct Windows writes changed the Linux group-file identity')
        if allocation:
            created = (root / ('windows-renamed.bin' if rename else 'windows-created.bin')).stat()
            if (created.st_uid, created.st_gid, stat.S_IMODE(created.st_mode), created.st_nlink) != (0, 0, 0o644, 1):
                raise ValueError('The elevated Windows create has incorrect owner, mode or link count')
        if reserve and (root / 'windows-reserved.bin').stat().st_blocks * 512 < 131072:
            raise ValueError('Linux reported less storage than the acknowledged reservation')
    print("Native write contents and namespace verified.", flush=True)


def linux_verify(vhd, full, mapped, aliases, allocation=False, rename=False, truncate=False, dirty=False, directory=False, reserve=False, unlink=False, directory_growth=False, unicode_names=False, cases=False):
    if os.name == "nt" or not vhd.is_file() or vhd.stat().st_size != 69632512:
        raise ValueError("Use Linux and a disposable fixed fixture VHD")
    with tempfile.TemporaryDirectory(dir=vhd.resolve().parent) as tmp:
        image, root = Path(tmp) / "partition.raw", Path(tmp) / "mnt"
        with vhd.open("rb") as source, image.open("xb") as out:
            source.seek(1024**2)
            for _ in range(64):
                block = source.read(1024**2)
                if len(block) != 1024**2:
                    raise ValueError("Truncated fixture partition")
                out.write(block)
        if dirty:
            with image.open('rb') as stream:
                stream.seek(1024 + 96)
                features, = struct.unpack('<I', stream.read(4))
            if not features & 4:
                raise ValueError('Expected an ext4 recovery flag on the power-cut image')
        else:
            # A clean Windows dismount must already be consistent before Linux recovery.
            subprocess.run(["e2fsck", "-fn", image], check=True)
        root.mkdir()
        subprocess.run(["mount", "-t", "ext4", "-o", "loop,rw,noexec,nodev,nosuid", image, root], check=True)
        try:
            verify(root, full, mapped, aliases, allocation, rename, truncate, directory, reserve, unlink, directory_growth, unicode_names, cases)
            with (root / "linux-after-native-windows").open("xb") as stream:
                stream.write(b"Linux mounted and wrote the Windows result\n")
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            subprocess.run(["umount", root], check=True)
        subprocess.run(["e2fsck", "-fn", image], check=True)
    print("Stock Linux accepted the native Windows writes and clean handoff.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("write", "verify", "linux"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--full", action="store_true", help="also require allocation, rename, hard links, truncate and delete")
    parser.add_argument("--mapped", action="store_true", help="also require shared writable mappings")
    parser.add_argument("--aliases", action="store_true", help="also overwrite existing hard-linked file data")
    parser.add_argument('--allocation', action='store_true', help='create a file and grow it across multiple allocation blocks')
    parser.add_argument('--rename', action='store_true', help='also rename the newly allocated file in its directory')
    parser.add_argument('--truncate', action='store_true', help='also verify shrinking, sparse extension and regrowing after truncate to zero')
    parser.add_argument('--dirty', action='store_true', help='require Linux kernel journal recovery before checking the power-cut result')
    parser.add_argument('--directory', action='store_true', help='also create a directory, child file and nested empty directory')
    parser.add_argument('--reserve', action='store_true', help='reserve unwritten space and verify failed whole-volume allocation preserves state')
    parser.add_argument('--unlink', action='store_true', help='create and remove a data file and an empty directory')
    parser.add_argument('--directory-growth', action='store_true', help='grow a directory through multiple blocks with 96 long empty file entries')
    parser.add_argument('--unicode', action='store_true', help='create, read, rename and delete names containing accented, Japanese and supplementary characters')
    parser.add_argument('--case-collisions', action='store_true', help='verify exact Linux case-distinct files and directory components')
    args = parser.parse_args()
    if args.rename and not args.allocation:
        parser.error('--rename requires --allocation')
    if args.step == "write":
        write_workload(args.path, args.full, args.mapped, args.aliases, args.allocation, args.rename, args.truncate, args.directory, args.reserve, args.unlink, args.directory_growth, args.unicode, args.case_collisions)
    elif args.step == "verify":
        verify(args.path, args.full, args.mapped, args.aliases, args.allocation, args.rename, args.truncate, args.directory, args.reserve, args.unlink, args.directory_growth, args.unicode, args.case_collisions)
    else:
        linux_verify(args.path, args.full, args.mapped, args.aliases, args.allocation, args.rename, args.truncate, args.dirty, args.directory, args.reserve, args.unlink, args.directory_growth, args.unicode, args.case_collisions)
