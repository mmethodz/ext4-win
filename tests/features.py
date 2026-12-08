"""Generate e2fsprogs format profiles on Linux and exercise native admission on Windows."""
import argparse
import base64
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import tempfile

# These are format capabilities. Every production mount still enforces read-only.
BASE = "has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum"
PROFILES = [
    ("legacy ext2", "none,filetype,sparse_super", "read-only", 1024, 128),
    ("indirect ext3", "none,filetype,has_journal,sparse_super", "read-only", 2048, 128),
    ("ext4 1K", "none," + BASE, "eligible", 1024, 256),
    ("ext4 2K", "none," + BASE, "eligible", 2048, 256),
    ("ext4 4K", "none," + BASE, "eligible", 4096, 256),
    ("32-bit block addresses", "none," + BASE + ",^64bit", "eligible", 4096, 256),
    ("journal absent", "none," + BASE + ",^has_journal", "read-only", 4096, 256),
    ("legacy group checksums", "none," + BASE + ",^metadata_csum,uninit_bg", "read-only", 4096, 256),
    ("orphan file", "none," + BASE + ",orphan_file", "eligible", 4096, 256),
    ("explicit checksum seed", "none," + BASE + ",metadata_csum_seed", "eligible", 4096, 256),
    ("orphan file and checksum seed", "none," + BASE + ",orphan_file,metadata_csum_seed", "eligible", 4096, 256),
    ("fast commits", "none," + BASE + ",fast_commit", "read-only", 4096, 256),
    ("project quota", "none," + BASE + ",quota,project", "read-only", 4096, 256),
    ("sparse_super2", "none," + BASE + ",^resize_inode,sparse_super2", "read-only", 4096, 256),
    ("metablock groups", "none," + BASE + ",^resize_inode,meta_bg", "read-only", 4096, 256),
    ("external attribute inodes", "none," + BASE + ",ea_inode", "reject", 4096, 256),
    ("512-byte inode", "none," + BASE, "eligible", 4096, 512),
    ("inline data", "none," + BASE + ",inline_data", "reject", 4096, 256),
    ("encrypted directories", "none," + BASE + ",encrypt", "reject", 4096, 256),
    ("case folding", "none," + BASE + ",casefold", "reject", 4096, 256),
    ("fs-verity", "none," + BASE + ",verity", "reject", 4096, 256),
    ("bigalloc", "none," + BASE + ",bigalloc,^resize_inode", "reject", 4096, 256),
    ("multiple mount protection", "none," + BASE + ",mmp", "reject", 4096, 256),
    ("large directory trees", "none," + BASE + ",large_dir", "reject", 4096, 256),
    ("64K blocks", "none,extent,filetype", "reject", 65536, 256),
]


def generate(output):
    rows = []
    with tempfile.TemporaryDirectory() as temp:
        image = Path(temp) / "format.raw"
        size = 128 * 1024**2
        for name, features, expected, block, inode in PROFILES:
            with image.open("wb") as file:
                file.truncate(size)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-b", str(block), "-I", str(inode),
                            "-O", features, image], check=True)
            report = subprocess.check_output(["dumpe2fs", "-h", image], text=True, stderr=subprocess.DEVNULL)
            actual = next(line.split(":", 1)[1].split() for line in report.splitlines() if line.startswith("Filesystem features:"))
            with image.open("rb") as file:
                file.seek(1024)
                sb = file.read(1024)
            rows.append(dict(name=name, features=actual, bytes=size, block=block, expected=expected,
                             header=base64.b64encode(sb).decode()))
    output.write_text(json.dumps(rows, indent=2))


def verify(path):
    from build_host import build_host
    from journal_replay import crc32c
    check = C.WinDLL(str(build_host())).Ext2CheckMount
    check.argtypes = [C.c_void_p, C.c_uint32, C.c_int64, C.c_void_p]
    check.restype = C.c_int32
    rows = json.loads(path.read_text())
    def test(name, header, size, sector, expected):
        geometry = (C.c_uint32 * 5)()
        status = check(C.create_string_buffer(bytes(header)), sector, size, geometry)
        actual = "reject" if status < 0 else "read-only" if geometry[4] else "eligible"
        if actual != expected: raise ValueError(f"{name}, sector {sector}: {actual}, expected {expected}")
    for row in rows:
        header = base64.b64decode(row["header"])
        for sector in (512, 4096):
            expected = "reject" if sector > row["block"] else row["expected"]
            test(row["name"], header, row["bytes"], sector, expected)
    baseline = next(row for row in rows if row["name"] == "ext4 4K")
    overrides = [
        ("unknown compatible bit", 92, "<I", 0x80000000, "read-only"),
        ("unknown incompatible bit", 96, "<I", 0x80000000, "reject"),
        ("unknown ro-compatible bit", 100, "<I", 0x80000000, "read-only"),
        ("on-disk read-only flag", 100, "<I", 0x1000, "read-only"),
        ("dirty journal", 96, "<I", 4, "reject"),
        ("pending orphan file", 100, "<I", 0x10000, "reject"),
        ("legacy orphan head", 232, "<I", 32, "reject"),
        ("external journal device", 228, "<I", 1, "reject"),
        ("unknown checksum algorithm", 373, "<B", 0x80, "reject"),
        ("filesystem errors recorded", 58, "<H", 2, "reject"),
        ("unsupported filesystem revision", 76, "<I", 2, "reject"),
    ]
    for name, off, fmt, bit, expected in overrides:
        sb = bytearray(base64.b64decode(baseline["header"]))
        struct.pack_into(fmt, sb, off, struct.unpack_from(fmt, sb, off)[0] | bit)
        struct.pack_into("<I", sb, 1020, crc32c(sb[:1020]))
        test(name, sb, baseline["bytes"], 512, expected)
    print(f"{len(rows)} e2fsprogs profiles on 512-byte and 4K sectors, plus {len(overrides)} feature/state mutations passed.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("step", choices=["generate", "verify"])
    p.add_argument("profiles", type=Path)
    options = p.parse_args()
    (generate if options.step == "generate" else verify)(options.profiles)
