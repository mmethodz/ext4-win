"""Build an isolated CLI and capture notification calls without broadcasting."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def main():
    vc, sdk = build.msvc(), build.windows_sdk()
    # This focused check uses the installed/cached kit and never downloads one.
    cached = build.BUILD / 'wdk' / build.WDK_VERSION
    if (sdk / 'Include' / build.KIT / 'km/ntifs.h').is_file():
        wdk = sdk
    elif ((cached / '.extracted').is_file() and
          (cached / '.extracted').read_text() == build.WDK_SHA256 and
          (cached / 'c/Include' / build.KIT / 'km/ntifs.h').is_file()):
        wdk = cached / 'c'
    else:
        raise SystemExit('Install or prepare the WDK before this isolated check.')
    compiler = vc / 'bin/Hostx64/x64'
    output = ROOT / 'build/explorer-refresh'
    objects = output / 'obj'
    objects.mkdir(parents=True, exist_ok=True)
    build.build_cli(compiler, vc, sdk, wdk, objects, output)
    executable = output / 'shell-notify-tests.exe'
    build.build_cli(compiler, vc, sdk, wdk, objects, output,
                    source=ROOT / 'tests/shell_notify.cpp', name=executable.name)
    unit = subprocess.check_output([executable], text=True)
    print(unit, end='')
    cli = output / 'ext4ctl.exe'
    help_text = subprocess.check_output([cli, '--help'], text=True, encoding='utf-8')
    if 'ext4ctl mount' not in help_text or 'ext4ctl unmount' not in help_text:
        raise AssertionError('The isolated CLI help smoke check failed')
    imports = subprocess.check_output([compiler / 'dumpbin.exe', '/nologo', '/imports', cli], text=True)
    if 'SHChangeNotify' not in imports or 'SHELL32.dll' not in imports:
        raise AssertionError('The production CLI does not import the shell notification API')
    (output / 'imports.txt').write_text(imports)
    report = dict(cli=str(cli), cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                  notification_mock='passed', checks=['drive-add', 'drive-remove', 'Unicode root path',
                  'nonblocking immediate delivery', 'unchanged notification suppression'],
                  cli_help='passed', shell32_import='SHChangeNotify', host_broadcasts=False,
                  host_drive_letters_changed=False, installed_or_packaged_files_modified=False,
                  documentation='https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shchangenotify')
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
