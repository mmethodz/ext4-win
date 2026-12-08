"""Use e2fsprogs as an independent recovery oracle for the Windows JBD2 writer."""
import argparse
import ctypes as C
import json
from itertools import product
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile

BS = 4096
FILE = "/native-commit.txt"
CONTENTS = b"created by the Windows ordered transaction test\n" * 24
OWNER_PATH = "/private/owner.txt"
OWNER = b"owner\n"
APPEND = b"Windows appended this data through an ordered ext4 transaction.\n"
COMMIT_TIME = 1796126400
SNAPSHOTS = {**{str(i): i >= 3 for i in range(1, 7)},
             "torn-payload": False, "commit-header-lost": False,
             "commit-before-flush": True, "torn-checkpoint": True, "clean-unmount": True}


def debug(image, command, write=False):
    p = subprocess.run(["debugfs", *(["-w"] if write else []), "-R", command, image],
                       capture_output=True, check=True)
    return p.stdout


def prepare(image, work):
    work.mkdir(parents=True, exist_ok=False)
    base, after = work / "base.raw", work / "after.raw"
    with image.open("rb") as src, base.open("xb") as out:
        src.seek(1024**2)
        for _ in range(64):
            part = src.read(1024**2)
            if len(part) != 1024**2: raise ValueError("Incomplete fixture partition")
            out.write(part)
    if debug(base, "cat /ext4-win-fixture") != b"ext4-win-test-v1\n":
        raise ValueError("Expected the ext4-win fixture")
    shutil.copyfile(base, after)
    with tempfile.NamedTemporaryFile(dir=work, prefix="payload-", delete=False) as source:
        source.write(CONTENTS)
        path = Path(source.name)
    try:
        debug(after, f'write "{path}" {FILE}', True)
    finally:
        path.unlink()
    if debug(after, f"cat {FILE}") != CONTENTS: raise ValueError("Reference creation failed")
    subprocess.run(["e2fsck", "-fn", after], check=True)
    journal = [int(x) for x in debug(base, "blocks <8>").split()]
    data = [int(x) for x in debug(after, f"blocks {FILE}").split()]
    changed = []
    with base.open("rb") as old, after.open("rb") as new:
        for i in range(base.stat().st_size // BS):
            if old.read(BS) != new.read(BS): changed.append(i)
    if set(changed) & set(journal) or not set(data) <= set(changed):
        raise ValueError("Unexpected reference journal or data layout")
    location = debug(base, f"imap {OWNER_PATH}")
    mapping = re.search(rb"Inode (\d+).*?located at block (\d+), offset (0x[0-9a-fA-F]+)", location, re.S)
    owner_blocks = [int(x) for x in debug(base, f"blocks {OWNER_PATH}").split()]
    if not mapping or len(owner_blocks) != 1 or debug(base, f"cat {OWNER_PATH}") != OWNER:
        raise ValueError("Unexpected owner file layout")
    (work / "layout.json").write_text(json.dumps({"journal": journal, "data": sorted(data),
                        "meta": sorted(set(changed) - set(data)), "owner": {
                            "ino": int(mapping[1]), "table": int(mapping[2]),
                            "offset": int(mapping[3], 16), "data": owner_blocks[0]}}))
    print(f"Reference creation changes {len(data)} data and {len(changed)-len(data)} metadata blocks.")


def crc32c(data):
    crc = 0xffffffff
    for b in data:
        crc ^= b
        for _ in range(8): crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc


def log_super(block, version):
    sb = bytearray(block)
    if struct.unpack_from(">I", sb, 28)[0]: raise ValueError("Test journal must be empty")
    flags = {1: 1, 2: 1 | 2 | 8, 3: 1 | 2 | 16}[version]
    struct.pack_into(">III", sb, 36, 0, flags, 0)
    if version != 1:
        sb[80] = 4
        struct.pack_into(">I", sb, 252, 0)
        struct.pack_into(">I", sb, 252, crc32c(sb[:1024]))
    return bytes(sb)


def native_commits(work):
    from build_host import build_host
    dll = C.WinDLL(str(build_host()))
    ptr, u32, u64, i32, u8 = C.c_void_p, C.c_uint32, C.c_uint64, C.c_int32, C.c_ubyte
    writefn = C.WINFUNCTYPE(i32, ptr, u8, u64, ptr)
    flushfn = C.WINFUNCTYPE(i32, ptr)
    validfn = C.WINFUNCTYPE(u8, ptr, u64)
    class IO(C.Structure):
        _fields_ = [("ctx", ptr), ("bytes", u32), ("length", u32), ("blocks", u64),
                    ("write", writefn), ("flush", flushfn), ("valid", validfn),
                    ("commit_seconds", u64), ("commit_ns", u32), ("state", i32)]
    class Block(C.Structure):
        _fields_ = [("home", u64), ("image", ptr)]
    dll.Ext4CommitOrdered.argtypes = [C.POINTER(IO), ptr, C.POINTER(Block), u32, C.POINTER(Block),
                                      u32, ptr, u32]
    dll.Ext4CommitOrdered.restype = i32
    dll.Ext4FinishOrderedVolume.argtypes = [C.POINTER(IO), ptr, ptr, ptr, u32]
    dll.Ext4FinishOrderedVolume.restype = i32
    dll.Ext4SetRecoveryFlag.argtypes = [ptr, u8]
    dll.Ext4SetRecoveryFlag.restype = i32
    def needs_recovery(block):
        image = C.create_string_buffer(block, BS)
        if dll.Ext4SetRecoveryFlag(C.byref(image, 1024), True) != 0:
            raise ValueError("Driver could not prepare the ext4 recovery flag")
        return image.raw
    layout = json.loads((work / "layout.json").read_text())
    if "owner" not in layout:
        raise ValueError("The fixture layout predates the append test. Run prepare in a new work directory.")
    journal = layout["journal"]
    journal_set = set(journal)
    base, after = work / "base.raw", work / "after.raw"
    def at(path, block):
        with path.open("rb") as f:
            f.seek(block * BS)
            return f.read(BS)
    def save_snapshot(folder, version, name, changes):
        with (folder / f"v{version}-cut{name}.blocks").open("wb") as out:
            for block, contents in sorted(changes.items()):
                out.write(struct.pack("<Q", block))
                out.write(contents)

    def partial_sectors(durable, pending, select):
        result = durable.copy()
        for home, new in pending.items():
            contents = bytearray(durable[home] if home in durable else at(base, home))
            for sector in range(BS // 512):
                if select(home, sector):
                    start = sector * 512
                    contents[start:start + 512] = new[start:start + 512]
            result[home] = bytes(contents)
        return result
    def run_case(folder, ordered, metadata):
        keep = []
        def images(changes):
            rows = (Block * len(changes))()
            for i, (block, contents) in enumerate(sorted(changes.items())):
                buf = C.create_string_buffer(contents, BS)
                keep.append(buf)
                rows[i] = Block(block, C.addressof(buf))
            return rows
        data, meta = images(ordered), images(metadata)
        run_matrix(folder, data, meta)

    def run_matrix(folder, data, meta):
        for version, cut in product((1, 2, 3), range(1, 7)):
            sb = log_super(at(base, journal[0]), version)
            durable = {0: needs_recovery(at(base, 0)), journal[0]: sb}
            volatile = {}
            barriers = 0
            @writefn
            def write(_, log, number, buf):
                if log and number >= len(journal): return -1
                volatile[journal[number] if log else number] = C.string_at(buf, BS)
                return 0
            @flushfn
            def flush(_):
                nonlocal barriers
                barriers += 1
                # The device may persist sectors in any order before a flush
                # returns. Materialize these cuts once from the complete run.
                if cut == 6 and barriers == 2:
                    save_snapshot(folder, version, "torn-payload", partial_sectors(
                        durable, volatile, lambda home, sector: (home + sector) % 2 == 0))
                if cut == 6 and barriers == 3:
                    save_snapshot(folder, version, "commit-header-lost", partial_sectors(
                        durable, volatile, lambda home, sector: sector != 0))
                    save_snapshot(folder, version, "commit-before-flush", durable | volatile)
                if cut == 6 and barriers == 4:
                    # Preserve a readable primary superblock in this case.
                    save_snapshot(folder, version, "torn-checkpoint", partial_sectors(
                        durable, volatile, lambda home, sector: home != 0 and (home + sector) % 2 == 0))
                # Cut after this barrier has reached storage, before the next stage.
                durable.update(volatile)
                volatile.clear()
                return -1 if cut < 6 and barriers == cut else 0
            @validfn
            def valid(_, number):
                return number not in journal_set
            io = IO(None, BS, len(journal), base.stat().st_size // BS, write, flush, valid, COMMIT_TIME, 0, 0)
            memory_super = C.create_string_buffer(sb, BS)
            status = dll.Ext4CommitOrdered(C.byref(io), memory_super, data, len(data), meta, len(meta),
                                         C.create_string_buffer(3*BS), 3*BS)
            if barriers != min(cut, 5) or (status == 0) != (cut == 6):
                raise ValueError(f"Unexpected commit status {status:#x} at barrier {barriers}, csum v{version}")
            if cut < 6 and memory_super.raw != sb:
                raise ValueError("Failed transaction advanced the caller's journal state")
            if cut < 6:
                retry = dll.Ext4CommitOrdered(C.byref(io), memory_super, data, len(data), meta,
                                             len(meta), C.create_string_buffer(3*BS), 3*BS)
                if retry >= 0 or io.state != 2 or barriers != cut:
                    raise ValueError("Uncertain device state permitted a retry before recovery")
            save_snapshot(folder, version, cut, durable)
            if cut == 6:
                fs_home = C.create_string_buffer(durable[0], BS)
                scratch = C.create_string_buffer(BS)
                status = dll.Ext4FinishOrderedVolume(C.byref(io), fs_home, memory_super, scratch, BS)
                if status or barriers != 7 or io.state != 3:
                    raise ValueError("Clean close failed to drain and persist the superblock")
                if dll.Ext4CommitOrdered(C.byref(io), memory_super, data, len(data), meta, len(meta),
                                         C.create_string_buffer(3*BS), 3*BS) >= 0 or barriers != 7:
                    raise ValueError("Closed coordinator admitted further writes")
                save_snapshot(folder, version, "clean-unmount", durable)
    run_case(work, {b: at(after, b) for b in layout["data"]},
             {b: needs_recovery(at(after, b)) if b == 0 else at(after, b) for b in layout["meta"]})
    # Only the existing file's locations come from debugfs. Windows constructs
    # both after-images from the original filesystem and the bytes to append.
    owner = layout["owner"]
    table = C.create_string_buffer(at(base, owner["table"]), BS)
    superblock = at(base, 0)[1024:2048]
    slot = struct.unpack_from("<H", superblock, 88)[0]
    offset = owner["offset"]
    if offset % slot or offset + slot > BS: raise ValueError("Invalid fixture inode offset")
    dll.TestAppendInode.argtypes = [ptr, ptr, u32, u32, u32, u32, u32]
    dll.TestAppendInode.restype = i32
    if dll.TestAppendInode(C.create_string_buffer(superblock), C.byref(table, offset), slot,
                           owner["ino"], len(OWNER), len(OWNER + APPEND), COMMIT_TIME) != 0:
        raise ValueError("Driver failed to encode the appended inode")
    payload = bytearray(at(base, owner["data"]))
    if payload[:len(OWNER)] != OWNER: raise ValueError("Unexpected existing file bytes")
    payload[len(OWNER):len(OWNER + APPEND)] = APPEND
    folder = work / "append"
    folder.mkdir(exist_ok=True)
    run_case(folder, {owner["data"]: bytes(payload)}, {owner["table"]: table.raw})
    print("Windows produced crash snapshots for a reference create and a natively encoded append.")


def materialize(work, folder, recovered, version, cut):
    shutil.copyfile(work / "base.raw", recovered)
    size = recovered.stat().st_size
    with recovered.open("r+b") as image, (folder / f"v{version}-cut{cut}.blocks").open("rb") as changes:
        while key := changes.read(8):
            block, = struct.unpack("<Q", key)
            payload = changes.read(BS)
            if len(payload) != BS or (block+1)*BS > size:
                raise ValueError("Invalid snapshot block")
            image.seek(block * BS)
            image.write(payload)


def kernel_handoff(image, root, create, append):
    # Mount a fresh regular-file copy before e2fsck has touched it. The host
    # running this command supplies Linux's stock ext4 and JBD2 implementations.
    if not stat.S_ISREG(image.stat().st_mode) or root.is_mount():
        raise ValueError("Expected a disposable image file and an unused mount directory")
    root.mkdir(exist_ok=True)
    subprocess.run(["mount", "-t", "ext4", "-o", "loop,rw,nodev,nosuid,noexec", image, root], check=True)
    try:
        trial = root / FILE.lstrip("/")
        if create:
            if trial.read_bytes() != CONTENTS: raise ValueError("Committed file differs after kernel replay")
        elif os.path.lexists(trial):
            raise ValueError("Uncommitted directory entry survived kernel replay")
        owner = root / "private/owner.txt"
        posix = owner.stat()
        if (posix.st_uid, posix.st_gid, stat.S_IMODE(posix.st_mode), owner.read_bytes()) != (1000, 1000, 0o600, OWNER + (APPEND if append else b"")):
            raise ValueError("File ownership, mode or contents changed")
        if append and (posix.st_mtime_ns, posix.st_ctime_ns) != (COMMIT_TIME * 10**9,) * 2:
            raise ValueError("Windows inode timestamps did not match Linux stat")
        if not (root / "alias.bin").samefile(root / "payload.bin"):
            raise ValueError("The fixture hard link no longer refers to the same inode")
        with (root / "linux-handoff.tmp").open("xb") as f:
            f.write(b"linux can continue writing\n")
            f.flush()
            os.fsync(f.fileno())
        (root / "linux-handoff.tmp").rename(root / "linux-handoff")
        fd = os.open(root, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        subprocess.run(["umount", root], check=True)
    if debug(image, "cat /linux-handoff") != b"linux can continue writing\n":
        raise ValueError("Linux's update did not persist across unmount")


def verify(work, kernel=False):
    count = 0
    for folder, version, cut in product((work, work / "append"), (1, 2, 3), SNAPSHOTS):
        with tempfile.TemporaryDirectory(dir=None if kernel else work) as temp:
            recovered = Path(temp) / "recovered.raw"
            materialize(work, folder, recovered, version, cut)
            create, append = (folder == work and SNAPSHOTS[cut]), (folder != work and SNAPSHOTS[cut])
            if cut == "clean-unmount":
                with recovered.open("rb") as f:
                    f.seek(1024 + 96)
                    if struct.unpack("<I", f.read(4))[0] & 4:
                        raise ValueError("Clean Windows close left ext4 marked for recovery")
                    journal = json.loads((work / "layout.json").read_text())["journal"]
                    f.seek(journal[0] * BS + 28)
                    if struct.unpack(">I", f.read(4))[0]:
                        raise ValueError("Clean Windows close left an active JBD2 journal")
                subprocess.run(["e2fsck", "-fn", recovered], check=True, stdout=subprocess.DEVNULL)
            if kernel:
                kernel_handoff(recovered, Path(temp) / "mnt", create, append)
            else:
                result = subprocess.run(["e2fsck", "-p", "-E", "journal_only", recovered], capture_output=True)
                if result.returncode not in (0, 1):
                    raise ValueError(f"Replay failed v{version} cut{cut}: {result.stdout!r} {result.stderr!r}")
            clean = subprocess.run(["e2fsck", "-fn", recovered], capture_output=True)
            if clean.returncode:
                raise ValueError(f"Consistency check failed v{version} cut{cut}: {clean.stdout!r} {clean.stderr!r}")
            actual = debug(recovered, f"cat {FILE}")
            if actual != (CONTENTS if create else b"") or debug(recovered, f"cat {OWNER_PATH}") != OWNER + (APPEND if append else b""):
                raise ValueError(f"Unexpected data after Linux replay v{version} cut{cut}")
            count += 1
    method = "Linux kernel mount, write, unmount" if kernel else "e2fsprogs journal replay"
    print(f"{method} and read-only e2fsck passed for all {count} snapshots.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["prepare", "commit", "verify", "verify-kernel"])
    parser.add_argument("work", type=Path)
    parser.add_argument("--fixture", type=Path)
    args = parser.parse_args()
    if args.step == "prepare":
        if not args.fixture: parser.error("prepare requires --fixture")
        prepare(args.fixture, args.work.resolve())
    elif args.step == "commit": native_commits(args.work)
    else: verify(args.work, kernel=args.step == "verify-kernel")
