"""Package the build machine's CPython runtime for the offline guest read test."""
import argparse
from pathlib import Path
import sys
import tempfile
import zipfile


def pack(destination):
    base = Path(sys.base_prefix)
    tag = f"python{sys.version_info.major}{sys.version_info.minor}"
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        stdlib = Path(temp) / (tag + ".zip")
        with zipfile.ZipFile(stdlib, "w", zipfile.ZIP_DEFLATED) as lib:
            for path in (base / "Lib").rglob("*.py"):
                name = path.relative_to(base / "Lib")
                if not set(name.parts) & {"site-packages", "__pycache__", "test", "tests"}:
                    lib.write(path, name)
        package = Path(temp) / "runtime.zip"
        with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as out:
            for name in ("python.exe", tag + ".dll", "LICENSE.txt"):
                out.write(base / name, name)
            for path in [*base.glob("vcruntime*.dll"), *(base / "DLLs").glob("*.dll"),
                         *(base / "DLLs").glob("*.pyd")]:
                out.write(path, path.relative_to(base))
            out.write(stdlib, stdlib.name)
            out.writestr(tag + "._pth", f"{stdlib.name}\nDLLs\n.\n")
        package.replace(destination)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("destination", type=Path)
    pack(args.parse_args().destination)
