"""Acknowledge shared mapped bytes while both mappings and file handles remain live."""
import argparse
import mmap
import os
from pathlib import Path
import time

EXPECTED = b"mmap!\n"


def write(root):
    if (root / "ext4-win-fixture").read_bytes() != b"ext4-win-test-v1\n":
        raise ValueError("Expected the generated disposable ext4 fixture")
    path = root / "group.txt"
    if path.read_bytes() != b"group\n":
        raise ValueError("Expected the unchanged single-link fixture file")
    with path.open("r+b", buffering=0) as writer, path.open("rb", buffering=0) as reader:
        with mmap.mmap(writer.fileno(), 0, access=mmap.ACCESS_WRITE) as view:
            with mmap.mmap(reader.fileno(), 0, access=mmap.ACCESS_READ) as other:
                view[:] = EXPECTED
                if other[:] != EXPECTED or reader.read() != EXPECTED:
                    raise ValueError("The second mapping and handle missed shared mapped bytes")
                view.flush()
                os.fsync(writer.fileno())
                print("EXT4LAB MMAP_FLUSH_ACK", flush=True)
                # The host freezes and terminates the guest after this marker.
                # Keep every file object and view live through that power cut.
                time.sleep(120)
                raise RuntimeError("The host did not cut power after the mapped flush acknowledgement")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    write(parser.parse_args().root)
