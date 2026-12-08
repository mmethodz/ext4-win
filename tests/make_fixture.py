"""Make a disposable GPT Linux-data fixed VHD using e2fsprogs and sfdisk on Linux."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
import struct
import time
import uuid


def build(output, block_size=4096, checksum_seed=False, partition_only=False, orphan_file=False, case_collisions=False,
          metadata_checksums=True):
    if not metadata_checksums and (checksum_seed or orphan_file):
        raise ValueError('The checksum-free fixture cannot request checksum seed or orphan-file checksums')
    if output.exists():
        raise SystemExit(f"Choose a new file. {output} already exists.")
    for program in ("mke2fs", "debugfs", "e2fsck", *(("sfdisk",) if not partition_only else ())):
        if not shutil.which(program):
            raise SystemExit(f"Missing fixture tool: {program}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=None if case_collisions else output.parent) as temp:
        work = Path(temp)
        seed = work / "seed"
        private = seed / "private"
        private.mkdir(parents=True)
        (seed / "ext4-win-fixture").write_bytes(b"ext4-win-test-v1\n")
        (seed / "payload.bin").write_bytes(bytes(range(256)) * 32768)
        (private / "owner.txt").write_bytes(b"owner\n")
        (seed / "group.txt").write_bytes(b"group\n")
        (seed / "alias.bin").hardlink_to(seed / "payload.bin")
        if case_collisions:
            for name, value in (("CaseTwin", b"upper file\n"), ("casetwin", b"lower file\n")):
                (seed / name).write_bytes(value)
            for name, value in (("CaseParent", b"upper directory\n"), ("caseparent", b"lower directory\n")):
                (seed / name).mkdir()
                (seed / name / "child.txt").write_bytes(value)
        fs = work / "fs.raw"
        with fs.open("xb") as f:
            f.truncate(64 * 1024**2)
        features = ",".join(("64bit", "extent", "metadata_csum" if metadata_checksums else "^metadata_csum,^uninit_bg",
                             "orphan_file" if orphan_file else "^orphan_file",
                             "metadata_csum_seed" if checksum_seed else "^metadata_csum_seed"))
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-b", str(block_size), "-I", "256",
                        "-O", features, "-d", seed,
                        "-L", "EXT4WINTEST", fs], check=True)
        commands = []
        for path, uid, gid, mode in [("/", 0, 0, "040755"), ("/private", 1000, 1000, "040700"),
                ("/private/owner.txt", 1000, 1000, "0100600"), ("/group.txt", 2000, 1000, "0100640"),
                ("/ext4-win-fixture", 0, 0, "0100644"), ("/payload.bin", 0, 0, "0100644")]:
            for field, value in [("mode", mode), ("uid", uid), ("gid", gid)]:
                commands.append(f"set_inode_field {path} {field} {value}")
        if case_collisions:
            for path, uid, gid, mode in [("/CaseTwin", 1000, 1000, "0100600"),
                    ("/casetwin", 0, 0, "0100600"), ("/CaseParent", 1000, 1000, "040700"),
                    ("/caseparent", 0, 0, "040700"),
                    ("/CaseParent/child.txt", 1000, 1000, "0100600"),
                    ("/caseparent/child.txt", 0, 0, "0100600")]:
                for field, value in [("mode", mode), ("uid", uid), ("gid", gid)]:
                    commands.append(f"set_inode_field {path} {field} {value}")
        edits = work / "fixture.debugfs"
        edits.write_text("\n".join(commands) + "\n")
        subprocess.run(["debugfs", "-w", "-f", edits, fs], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["e2fsck", "-fn", fs], check=True)
        if partition_only:
            with output.open("xb") as out, fs.open("rb") as src:
                shutil.copyfileobj(src, out)
            return
        disk = work / "disk.raw"
        with disk.open("xb") as f:
            # Exact VHD CHS geometry for the fixed 64 MiB partition and both GPTs.
            f.truncate(1000 * 8 * 17 * 512)
        sectors = fs.stat().st_size // 512
        layout = (f"label: gpt\nunit: sectors\n\nstart=2048, size={sectors}, "
                  "type=0fc63daf-8483-4772-8e79-3d69d8477de4\n")
        subprocess.run(["sfdisk", "--no-reread", "--no-tell-kernel", disk],
                       input=layout, text=True, check=True, stdout=subprocess.DEVNULL)
        with disk.open("r+b") as out, fs.open("rb") as src:
            out.seek(1024**2)
            shutil.copyfileobj(src, out)
        size = disk.stat().st_size
        footer = bytearray(struct.pack(">8sIIQI4sI4sQQHBBII16sB427x", b"conectix", 2, 0x10000,
                0xffffffffffffffff, int(time.time()) - 946684800, b"e4wn", 0x10000, b"Wi2k",
                size, size, 1000, 8, 17, 2, 0, uuid.uuid4().bytes, 0))
        struct.pack_into(">I", footer, 64, ~sum(footer) & 0xffffffff)
        with disk.open("ab") as out:
            out.write(footer)
        # Exclusive creation also protects against another fixture builder winning the race.
        with output.open("xb") as out, disk.open("rb") as src:
            shutil.copyfileobj(src, out)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("output", type=Path)
    args.add_argument("--block-size", type=int, choices=[1024, 2048, 4096], default=4096)
    args.add_argument("--checksum-seed", action="store_true")
    args.add_argument("--orphan-file", action="store_true")
    args.add_argument("--case-collisions", action="store_true", help="include Linux names differing only in case and their POSIX permissions")
    args.add_argument("--partition-only", action="store_true")
    args.add_argument("--no-metadata-checksum", action="store_true", help="explicitly create a stock checksum-free fixture for 512n tests")
    options = args.parse_args()
    build(options.output.resolve(), options.block_size, options.checksum_seed, options.partition_only,
          options.orphan_file, options.case_collisions, not options.no_metadata_checksum)
