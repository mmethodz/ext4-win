"""Capture Linux JBD2 at a block-device power cut on an isolated fixture copy."""
import argparse
from collections import Counter
import contextlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import uuid


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def wrapped_transaction(image, journal, block_size):
    with image.open("rb") as f:
        f.seek(journal[0] * block_size + 24)
        sequence, start = struct.unpack(">II", f.read(8))
        if start < len(journal) // 2: return False
        # A current commit below the active tail is evidence of ring wrap.
        for home in journal[1:48]:
            f.seek(home * block_size)
            magic, kind, seq = struct.unpack(">III", f.read(12))
            if magic == 0xc03b3998 and kind == 2 and (seq - sequence) % 2**32 < len(journal):
                return True
        return False


def seed_rollover(image, block_size):
    from journal_replay import crc32c
    head = int(command("debugfs", "-R", "bmap <8> 0", image))
    with image.open("r+b") as f:
        f.seek(head * block_size)
        sb = bytearray(f.read(1024))
        if struct.unpack_from(">II", sb) != (0xc03b3998, 4) or struct.unpack_from(">I", sb, 28)[0]:
            raise ValueError("Expected an empty internal JBD2 journal")
        # Only the starting counter on the clean disposable medium is seeded.
        # Linux allocates the transaction IDs and writes every descriptor and commit.
        struct.pack_into(">I", sb, 24, 0xfffffffd)
        if struct.unpack_from(">I", sb, 40)[0] & 0x18:
            sb[252:256] = bytes(4)
            struct.pack_into(">I", sb, 252, crc32c(sb))
        f.seek(head * block_size)
        f.write(sb)


def check_transaction_shape(crash, journal, bs, start, sequence, scenario):
    descriptors = Counter()
    commits = []
    with crash.open("rb") as f:
        for home in journal[start:] + journal[1:start]:
            f.seek(home * bs)
            magic, kind, tid = struct.unpack(">III", f.read(12))
            if magic != 0xc03b3998 or (tid - sequence) % 2**32 >= len(journal):
                continue
            if kind == 1: descriptors[tid] += 1
            if kind == 2: commits.append(tid)
    if scenario == "sequence-rollover" and (0xffffffff, 0) not in zip(commits, commits[1:]):
        raise ValueError("The live Linux journal did not commit across the sequence rollover")
    if scenario == "multi-descriptor" and not any(descriptors[tid] >= 2 for tid in commits):
        raise ValueError("No committed Linux transaction used multiple descriptors")


def capture(source, output, scenario, data_mode):
    if not source.is_file() or source.stat().st_size != 64 * 1024**2:
        raise ValueError("Expected a 64 MiB fixture partition image")
    if command("debugfs", "-R", "cat /ext4-win-fixture", source) != "ext4-win-test-v1":
        raise ValueError("Unknown source fixture")
    with source.open("rb") as f:
        f.seek(1024 + 24)
        block_size = 1024 << struct.unpack("<I", f.read(4))[0]
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        image, root = Path(tmp) / "scratch.raw", Path(tmp) / "mnt"
        shutil.copyfile(source, image)
        root.mkdir()
        if scenario == "sequence-rollover":
            seed_rollover(image, block_size)
        if scenario == "multi-descriptor" and (data_mode != "journal" or block_size != 1024):
            raise ValueError("Use a 1 KiB block fixture with --data-mode journal for the large transaction")
        if scenario == "orphan":
            command("tune2fs", "-O", "orphan_file", image)
        loop = command("losetup", "--find", "--show", image)
        cleanup.callback(subprocess.run, ["losetup", "-d", loop], check=True)
        name = "ext4win-test-" + uuid.uuid4().hex
        sectors = image.stat().st_size // 512
        command("dmsetup", "create", name, "--table", f"0 {sectors} linear {loop} 0")
        cleanup.callback(subprocess.run, ["dmsetup", "remove", "--retry", name], check=True)
        command("mount", "-t", "ext4", "-o", f"rw,data={data_mode},commit=600,nodev,nosuid,noexec",
                f"/dev/mapper/{name}", root)
        cleanup.callback(subprocess.run, ["umount", root], check=True)
        directory = os.open(root, os.O_DIRECTORY)
        cleanup.callback(os.close, directory)
        path = root / "linux-committed"
        with path.open("xb") as file:
            file.write(b"committed by Linux JBD2\n")
            file.flush()
            os.fsync(file.fileno())
        os.fsync(directory)
        if data_mode == "journal":
            # A user-data block beginning with the JBD2 magic has its first
            # four bytes escaped in the journal and restored during recovery.
            with (root / "journal-data").open("xb") as data:
                data.write(bytes.fromhex("c03b3998") + b"escaped Linux file data" + bytes(block_size - 27))
                data.flush()
                os.fsync(data.fileno())
            os.fsync(directory)
        if scenario in ("orphan", "legacy-orphan"):
            held = (root / "held-open").open("xb")
            cleanup.callback(held.close)
            held.write(b"x" * 8192)
            held.flush()
            os.fsync(held.fileno())
            (root / "held-open").unlink()
            os.fsync(directory)
        elif scenario == "sequence-rollover":
            with (root / "rollover-data").open("xb", buffering=0) as f:
                for n in range(6):
                    f.write(struct.pack("<I", n))
                    os.fsync(f.fileno())
        elif scenario == "multi-descriptor":
            with (root / "large-transaction").open("xb") as f:
                f.write(bytes(range(256)) * 512)
                f.flush()
                os.fsync(f.fileno())
            os.fsync(directory)
        elif scenario == "rename":
            path.rename(root / "linux-renamed")
            os.fsync(directory)
        elif scenario == "revoke":
            # Directory blocks are journaled metadata. Freeing committed
            # directories forces JBD2 to revoke their former home locations.
            dirs = [root / f"retired-{i}" for i in range(24)]
            for entry in dirs:
                entry.mkdir()
            os.fsync(directory)
            for entry in dirs:
                entry.rmdir()
            os.fsync(directory)
            with (root / "reallocated-data").open("xb") as data:
                data.write(bytes(range(256)) * 1024)
                data.flush()
                os.fsync(data.fileno())
            os.fsync(directory)
        elif scenario == "wrap":
            journal = [int(x) for x in command("debugfs", "-R", "blocks <8>", source).split()]
            with (root / "ring-counter").open("xb", buffering=0) as stream:
                for n in range(1, 1501):
                    stream.write(struct.pack("<Q", n))
                    os.fsync(stream.fileno())
                    if n % 4 == 0 and wrapped_transaction(image, journal, block_size): break
                else: raise ValueError("Workload did not wrap the active Linux journal")
        # A later unflushed change is deliberately in flight. Never freeze or
        # unmount the filesystem before the capture, as both checkpoint its log.
        with (root / "linux-pending").open("xb") as pending:
            pending.write(b"unacknowledged\n")
            pending.flush()
            command("dmsetup", "suspend", "--nolockfs", "--noflush", name)
            try:
                shutil.copyfile(image, output / "crash.raw")
                # Disconnect this disposable device. Later kernel writes cannot
                # retroactively clean or checkpoint the captured medium.
                command("dmsetup", "load", name, "--table", f"0 {sectors} error")
            finally:
                command("dmsetup", "resume", name)
    crash = output / "crash.raw"
    journal = [int(x) for x in command("debugfs", "-R", "blocks <8>", crash).split()]
    with crash.open("rb") as f:
        f.seek(1024)
        sb = f.read(1024)
        bs = 1024 << struct.unpack_from("<I", sb, 24)[0]
        f.seek(journal[0] * bs)
        jsb = f.read(bs)
    sequence, start = struct.unpack_from(">II", jsb, 24)
    if not (struct.unpack_from("<I", sb, 96)[0] & 4) or not start:
        raise ValueError("Capture did not contain a Linux journal requiring replay")
    if scenario in ("sequence-rollover", "multi-descriptor"):
        check_transaction_shape(crash, journal, bs, start, sequence, scenario)
    if data_mode == "journal":
        with crash.open("rb") as f:
            for block in journal[1:]:
                f.seek(block * bs)
                if f.read(27) == bytes(4) + b"escaped Linux file data":
                    break
            else:
                raise ValueError("No escaped user-data block in the captured Linux journal")
    (output / "layout.json").write_text(json.dumps(dict(journal=journal, bytes=bs, scenario=scenario, data_mode=data_mode)))
    print(f"{scenario}, data={data_mode}: Linux dirty image, journal sequence {sequence}, first log block {start}.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("scenario", choices=["create", "rename", "revoke", "wrap", "sequence-rollover",
                                        "multi-descriptor", "orphan", "legacy-orphan"])
    p.add_argument("--data-mode", choices=["ordered", "journal", "writeback"], default="ordered")
    args = p.parse_args()
    capture(args.source, args.output, args.scenario, args.data_mode)
