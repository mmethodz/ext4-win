"""Compare the Windows driver's recovery of Linux journals with Linux e2fsprogs."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def rejected_journals(image, layout, scan, buffer):
    from journal_replay import crc32c
    start = layout["bytes"] * layout["journal"][0]
    original = bytes(image[start:start + 1024])
    baseline = hashlib.sha256(image).digest()
    # Make the feature variants internally checksummed so the feature gate is
    # exercised independently of checksum rejection.
    for name, offset, bit in (("compat", 36, 0x80000000), ("incompat", 40, 0x80000000),
                              ("ro compat", 44, 1), ("fast commit", 40, 32),
                              ("async commit", 40, 4), ("journal error", 32, 5),
                              ("superblock checksum", 252, 1)):
        sb = bytearray(original)
        if offset == 252:
            sb[252] ^= 1
        else:
            struct.pack_into(">I", sb, offset, struct.unpack_from(">I", sb, offset)[0] | bit)
            sb[252:256] = bytes(4)
            struct.pack_into(">I", sb, 252, crc32c(sb))
        image[start:start + 1024] = sb
        stats = (C.c_uint32 * 7)()
        if scan(buffer, stats) >= 0 or stats[0] or stats[2] or image[start:start + 1024] != sb:
            raise ValueError(f"Recovery performed I/O on the rejected {name} journal")
        image[start:start + 1024] = original
        if hashlib.sha256(image).digest() != baseline:
            raise ValueError(f"Recovery changed the volume on a rejected {name} journal")
    print("Seven unsupported or damaged JBD2 headers refused before replay I/O.")


def check_record_checksums(image, layout, scan):
    bs, log = layout["bytes"], layout["journal"]
    start = struct.unpack_from(">I", image, log[0] * bs + 28)[0]
    sequence = struct.unpack_from(">I", image, log[0] * bs + 24)[0]
    if image[log[start] * bs:log[start] * bs + 12] != struct.pack(">III", 0xc03b3998, 1, sequence):
        raise ValueError("Expected the first Linux descriptor")
    revoke = next(home for home in log[1:] if image[home * bs:home * bs + 8] == struct.pack(">II", 0xc03b3998, 5))
    for kind, offset in (("descriptor", (log[start] + 1) * bs - 1),
                         ("payload", log[start + 1] * bs + 48), ("revoke", (revoke + 1) * bs - 1)):
        damaged = image.copy()
        damaged[offset] ^= 1
        stats = (C.c_uint32 * 7)()
        if scan((C.c_ubyte * len(damaged)).from_buffer(damaged), stats) >= 0 or stats[6]:
            raise ValueError(f"Recovery accepted a bad {kind} checksum")
        if damaged[log[0] * bs:log[0] * bs + bs] != image[log[0] * bs:log[0] * bs + bs]:
            raise ValueError(f"Recovery retired a journal with a bad {kind} checksum")
    print("Bad Linux descriptor, tagged payload and revoke checksums retained the dirty journal.")


def replay(folder, dll):
    dl = dll.TestReplayLinuxJournal
    dl.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32, C.c_void_p, C.c_uint32, C.c_void_p, C.c_int32, C.c_void_p]
    dl.restype = C.c_int
    layout = json.loads((folder / "layout.json").read_text())
    image = bytearray((folder / "crash.raw").read_bytes())
    superblock = bytes(image[1024:2048])
    if not struct.unpack_from("<I", superblock, 96)[0] & 4:
        raise ValueError("Expected a Linux journal requiring recovery")
    vector = (C.c_uint64 * len(layout["journal"]))(*layout["journal"])
    stats = (C.c_uint32 * 7)()
    buf = (C.c_ubyte * len(image)).from_buffer(image)
    if layout["scenario"] in ("orphan", "legacy-orphan"):
        if layout["scenario"] == "orphan" and not (struct.unpack_from("<I", superblock, 100)[0] & 0x10000):
            raise ValueError("Linux did not publish the active orphan feature")
        # A legacy orphan head may be journaled but not checkpointed at the
        # instant of the cut. In that case the recovery bit still blocks mount.
        dll.Ext2CheckMount.argtypes = [C.c_void_p, C.c_uint32, C.c_int64, C.c_void_p]
        if dll.Ext2CheckMount(C.create_string_buffer(superblock), 512, len(image), (C.c_uint32 * 5)()) >= 0:
            raise ValueError("Mount admitted an unprocessed orphan file")
        if layout["scenario"] == "legacy-orphan":
            # The journal can publish an orphan head that the original home
            # superblock did not yet contain. Check again after replay.
            if dl(buf, len(image), layout["bytes"], vector, len(vector), stats, 0, None) >= 0 or stats[6]:
                raise ValueError("Recovery marked the legacy orphan chain clean")
            if not struct.unpack_from("<I", image, 1024 + 232)[0]:
                raise ValueError("Linux did not journal a legacy orphan head")
        print(f"Windows refused the Linux {layout['scenario']} open-unlink capture.")
        return
    def scan(buffer, result, cut=0, snapshot=None):
        return dl(buffer, len(image), layout["bytes"], vector, len(vector), result, cut, snapshot)
    if layout["scenario"] == "revoke":
        check_record_checksums(image, layout, scan)
    if layout["scenario"] == "sequence-rollover":
        # A failed commit checksum must remain an error even when its ID is zero.
        for tid in (0xffffffff, 0):
            header = struct.pack(">III", 0xc03b3998, 2, tid)
            (commit,) = [b * layout["bytes"] for b in layout["journal"][1:]
                         if image[b * layout["bytes"]:b * layout["bytes"] + 12] == header]
            image[commit + 16] ^= 1
            before = hashlib.sha256(image).digest()
            failed = (C.c_uint32 * 7)()
            if scan(buf, failed) >= 0 or failed[0] or hashlib.sha256(image).digest() != before:
                raise ValueError(f"Torn commit {tid} was admitted or changed the volume")
            image[commit + 16] ^= 1
        print("Torn commit checksums on both sides of transaction ID rollover refused.")
    if layout["scenario"] == "create" and layout.get("data_mode", "ordered") == "ordered":
        rejected_journals(image, layout, scan, buf)
    status = scan(buf, stats)
    if status or not stats[0]:
        raise ValueError(f"Native replay status {status}, home writes {stats[0]}, journal reads {stats[2]}, next sequence {stats[3]}, last log {stats[4]}, tag bytes {stats[5]}")
    if layout["scenario"] == "revoke" and not stats[1]:
        raise ValueError("The capture contains no exercised revoke hit")
    flags = struct.unpack_from("<I", superblock, 96)[0]
    if bool(stats[6]) == bool(flags & 0x2000): raise ValueError("Unexpected feature policy for clean close")
    points = [max(1, stats[0] // 2)]
    if stats[6]: points.append(-1)
    for cut in points:
        original = bytearray((folder / "crash.raw").read_bytes())
        second_cut = bytearray(len(original))
        view = (C.c_ubyte * len(image))
        again = (C.c_uint32 * 7)()
        if scan(view.from_buffer(original), again, cut, view.from_buffer(second_cut)):
            raise ValueError("Failed to capture Windows recovery in progress")
        if struct.unpack_from("<H", second_cut, 1024 + 56)[0] != 0xef53:
            raise ValueError("Requested recovery boundary was never reached")
        if scan(view.from_buffer(second_cut), again) or second_cut != image:
            raise ValueError(f"Second crash during Windows replay changed the final volume at cut {cut}")
    (folder / "windows-replay.raw").write_bytes(image)
    boundary = "retired journal and closed clean" if stats[6] else "read-only recovery projection"
    print(f"{layout['scenario']}: native recovery replayed {stats[0]} home blocks; {stats[1]} revoke hits; {boundary}; {len(points)} repeat-crash checks.")


def compare(folder, kernel=False):
    layout = json.loads((folder / "layout.json").read_text())
    scenario = layout["scenario"]
    if scenario in ("orphan", "legacy-orphan"):
        raise ValueError("An active orphan file has a refusal test, not a successful writable replay.")
    image = folder / "windows-replay.raw"
    bs = layout["bytes"]
    with tempfile.TemporaryDirectory() as temp:
        reference = Path(temp) / "reference.raw"
        shutil.copyfile(folder / "crash.raw", reference)
        retried = subprocess.run(["e2fsck", "-p", "-E", "journal_only", reference], capture_output=True)
        if retried.returncode not in (0, 1): raise RuntimeError(retried.stderr)
        skip = set(layout["journal"]) | {1024 // bs}
        compared = 0
        with image.open("rb") as win, reference.open("rb") as linux:
            for block in range(image.stat().st_size // bs):
                a, b = win.read(bs), linux.read(bs)
                if block not in skip:
                    if a != b: raise ValueError(f"Different recovered home block {block} ({scenario})")
                    compared += 1
            win.seek(1024)
            linux.seek(1024)
            ws, ls = win.read(1024), linux.read(1024)
            for start, stop in ((0, 44), (88, 96), (100, 120), (224, 232), (336, 348), (624, 628)):
                if ws[start:stop] != ls[start:stop]:
                    raise ValueError(f"Different recovered superblock fields at offset {start}")
            win_flags = struct.unpack_from("<I", ws, 96)[0]
            linux_flags = struct.unpack_from("<I", ls, 96)[0]
            if win_flags & ~4 != linux_flags & ~4: raise ValueError("Filesystem feature change during replay")
            win.seek(layout["journal"][0] * bs + 28)
            start = struct.unpack(">I", win.read(4))[0]
            expected_dirty = bool(win_flags & 0x2000)
            if bool(win_flags & 4) != expected_dirty or bool(start) != expected_dirty:
                raise ValueError("Incorrect filesystem or journal state at handoff")
        name = "linux-renamed" if scenario == "rename" else "linux-committed"
        contents = subprocess.check_output(["debugfs", "-R", f"cat /{name}", image], stderr=subprocess.DEVNULL)
        if contents != b"committed by Linux JBD2\n": raise ValueError("Missing or damaged committed file")
        if scenario == "revoke":
            actual = subprocess.check_output(["debugfs", "-R", "cat /reallocated-data", image], stderr=subprocess.DEVNULL)
            if actual != bytes(range(256)) * 1024: raise ValueError("Replayed freed metadata over file data")
        if scenario == "sequence-rollover":
            actual = subprocess.check_output(["debugfs", "-R", "cat /rollover-data", image], stderr=subprocess.DEVNULL)
            if actual != struct.pack("<6I", *range(6)): raise ValueError("Lost a commit across sequence rollover")
        if scenario == "multi-descriptor":
            actual = subprocess.check_output(["debugfs", "-R", "cat /large-transaction", image], stderr=subprocess.DEVNULL)
            if actual != bytes(range(256)) * 512: raise ValueError("Incomplete multi-descriptor transaction")
        if layout.get("data_mode") == "journal":
            data = subprocess.check_output(["debugfs", "-R", "cat /journal-data", image], stderr=subprocess.DEVNULL)
            if data != bytes.fromhex("c03b3998") + b"escaped Linux file data" + bytes(bs - 27):
                raise ValueError("Did not restore escaped user data")
        # A read-only check cannot replay or repair the Windows output.
        check = subprocess.run(["e2fsck", "-fn", image], capture_output=True)
        if check.returncode: raise ValueError(check.stdout.decode(errors="replace") + check.stderr.decode(errors="replace"))
        if kernel:
            if not image.is_file():
                raise ValueError("Expected a disposable recovered image")
            copy, root = Path(temp) / "handoff.raw", Path(temp) / "mounted"
            shutil.copyfile(image, copy)
            root.mkdir()
            subprocess.run(["mount", "-t", "ext4", "-o", "loop,rw,noexec,nodev,nosuid", copy, root], check=True)
            try:
                if (root / name).read_bytes() != contents:
                    raise ValueError("Stock kernel disagrees on the recovered file")
                with (root / "linux-after-windows-recovery").open("xb") as f:
                    f.write(b"linux handoff\n")
                    f.flush()
                    os.fsync(f.fileno())
            finally:
                subprocess.run(["umount", root], check=True)
            subprocess.run(["e2fsck", "-fn", copy], check=True, stdout=subprocess.DEVNULL)
    print(f"{scenario}: {compared} home blocks matched Linux recovery, file contents and e2fsck -fn passed.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("step", choices=["replay", "compare"])
    p.add_argument("captures", nargs="+", type=Path)
    p.add_argument("--kernel", action="store_true", help="also mount a disposable copy with the Linux kernel")
    opts = p.parse_args()
    if opts.step == "replay":
        from build_host import build_host
        driver = C.WinDLL(str(build_host()))
        for folder in opts.captures:
            replay(folder, driver)
    else:
        for folder in opts.captures:
            compare(folder, opts.kernel)
