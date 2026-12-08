"""Build only the native ext4 formatter and its disposable regular-image adapter."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def main():
    vc, sdk = build.msvc(), build.windows_sdk()
    output = ROOT / 'build/format-check'
    output.mkdir(parents=True, exist_ok=True)
    includes = [vc / 'include', *[sdk / 'Include' / build.KIT / part for part in ('ucrt', 'shared', 'um')]]
    libs = [vc / 'lib/x64', *[sdk / 'Lib' / build.KIT / part / 'x64' for part in ('ucrt', 'um')]]
    for name in ('format_image', 'format_safety'):
        subprocess.run([vc / 'bin/Hostx64/x64/cl.exe', '/nologo', '/std:c++17', '/EHsc', '/MT', '/O2',
                        '/W4', '/WX', '/utf-8', *[f'/I{x}' for x in includes],
                        ROOT / 'tools/ext4format.cpp', ROOT / f'tests/{name}.cpp',
                        f'/Fe:{output / (name + ".exe")}', '/link', *[f'/libpath:{x}' for x in libs]],
                       cwd=output, check=True)


if __name__ == '__main__':
    main()
