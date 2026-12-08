"""Build the x64 filesystem driver with MSVC, the Windows SDK, and the WDK."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request
import uuid
import winreg
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "Ext4Fsd"
BUILD = ROOT / "build"
KIT = "10.0.26100.0"
WDK_VERSION = "10.0.26100.6584"
WDK_SHA256 = "c393d03dfb640b5c92f546b32f6770ef68cd3aaf691956e7d66d8e2c28a1b55e"


def windows_sdk():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows Kits\Installed Roots",
                        access=winreg.KEY_READ | winreg.KEY_WOW64_32KEY) as key:
        root = Path(winreg.QueryValueEx(key, "KitsRoot10")[0])
    if not (root / "Include" / KIT / "shared" / "ntdef.h").is_file():
        raise SystemExit(f"Install Windows SDK {KIT}.")
    return root


def msvc():
    vswhere = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    installation = subprocess.check_output(
        [vswhere, "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath",
         "-utf8"], encoding="utf-8-sig").strip()
    if not installation:
        raise SystemExit("Install Visual Studio Build Tools with Desktop development with C++.")
    vc = Path(installation) / "VC"
    version = (vc / "Auxiliary/Build/Microsoft.VCToolsVersion.default.txt").read_text().strip()
    return vc / "Tools/MSVC" / version


def windows_wdk(sdk):
    if (sdk / "Include" / KIT / "km/ntifs.h").is_file():
        return sdk
    package = BUILD / "downloads" / f"wdk.{WDK_VERSION}.nupkg"
    dest = BUILD / "wdk" / WDK_VERSION
    marker = dest / ".extracted"
    if marker.is_file() and marker.read_text() == WDK_SHA256:
        return dest / "c"
    package.parent.mkdir(parents=True, exist_ok=True)
    if not package.exists():
        url = ("https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/"
               f"{WDK_VERSION}/microsoft.windows.wdk.x64.{WDK_VERSION}.nupkg")
        print(f"Downloading Microsoft WDK {WDK_VERSION}", flush=True)
        with tempfile.TemporaryDirectory(dir=package.parent) as temp:
            download = Path(temp) / "wdk.nupkg"
            urllib.request.urlretrieve(url, download)
            download.replace(package)
    with package.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != WDK_SHA256:
            raise SystemExit(f"WDK checksum mismatch. Remove {package} and retry.")
    with zipfile.ZipFile(package) as archive:
        archive.extractall(dest)
    marker.write_text(WDK_SHA256)
    return dest / "c"


def build_cli(compiler, vc, sdk, wdk, obj, output, source=None, name="ext4ctl.exe"):
    source = source or ROOT / "tools/ext4ctl.cpp"
    formatter = [ROOT / "tools/ext4format.cpp"] if source.name in ("ext4ctl.cpp", "mountmgr.cpp", "formatcli.cpp") else []
    headers = [vc / "include", SOURCE / "include", *[sdk / "Include" / KIT / folder
               for folder in ("ucrt", "shared", "um")], wdk / "Include" / KIT / "km"]
    libs = [vc / "lib/x64", *[sdk / "Lib" / KIT / folder / "x64" for folder in ("ucrt", "um")]]
    subprocess.run([compiler / "cl.exe", "/nologo", "/std:c++17", "/EHsc", "/MT", "/O2",
                    "/guard:cf", "/utf-8", "/W4", "/WX", "/DUNICODE", "/D_UNICODE",
                    *[f"/I{p}" for p in headers], source, *formatter,
                    f"/Fe:{output / name}", "/link", "/guard:cf", "/dynamicbase",
                    *[f"/libpath:{p}" for p in libs], "advapi32.lib", "setupapi.lib", "ole32.lib",
                    "cfgmgr32.lib", "shell32.lib"],
                   cwd=obj, check=True)


def build(sign_thumbprint=None, sign_pfx=None, output=None, lab_512n_super=None):
    lab_uuid = uuid.UUID(str(lab_512n_super)) if lab_512n_super else None
    if lab_uuid and not lab_uuid.int:
        raise SystemExit('A lab build must bind a nonzero generated filesystem UUID.')
    sdk = windows_sdk()
    vc = msvc()
    wdk = windows_wdk(sdk)
    compiler = vc / "bin/Hostx64/x64"
    sdk_inc = sdk / "Include" / KIT
    km_inc = wdk / "Include" / KIT / "km"
    km_lib = wdk / "Lib" / KIT / "km/x64"
    sdk_bin = sdk / "bin" / KIT / "x64"
    flavor = f'lab512n-{lab_uuid.hex}' if lab_uuid else None
    obj = BUILD / 'obj' / flavor / 'x64' if flavor else BUILD / "obj/x64"
    obj.mkdir(parents=True, exist_ok=True)
    if flavor:
        lab_root = (BUILD / flavor).resolve()
        output = (output or lab_root / 'x64').resolve()
        if output != lab_root and lab_root not in output.parents:
            raise SystemExit(f'Lab package output must stay under {lab_root}; production output is protected.')
    else:
        output = output or BUILD / "x64"
    output.mkdir(parents=True, exist_ok=True)
    project = ET.parse(SOURCE / "Ext4Fsd.vcxproj")
    sources = [SOURCE / node.attrib["Include"]
               for node in project.findall(".//{*}ClCompile[@Include]")]
    includes = [SOURCE / "include", SOURCE / "include/linux", km_inc, km_inc / "crt",
                sdk_inc / "shared", vc / "include"]
    flags = ["/nologo", "/c", "/MP4", "/kernel", "/GS", "/guard:cf", "/Zl", "/O2",
             "/Oi", "/Gy", "/Z7", "/W3", "/wd4996", "/wd4366", "/wd4627", "/wd4995",
             "/D_AMD64_", "/DAMD64", "/D_WIN64", "/D_WIN32_WINNT=0x0A00",
             "/DNTDDI_VERSION=0x0A000008", "/D__KERNEL__",
             "/DUNICODE", "/D_UNICODE", "/DNDEBUG", "/DWINNT=1"]
    if lab_uuid:
        flags.extend(['/DEXT4_LAB_512N_SUPER=1',
                      '/DEXT4_LAB_512N_UUID={' + ','.join(f'0x{x:02x}' for x in lab_uuid.bytes) + '}'])
    subprocess.run([compiler / "cl.exe", *flags, *[f"/I{p}" for p in includes], *sources],
                   cwd=obj, check=True)
    resource = obj / "Ext4Fsd.res"
    subprocess.run([sdk_bin / "rc.exe", "/nologo", "/i", sdk_inc / "um", "/i",
                    sdk_inc / "shared", "/fo", resource, SOURCE / "Ext4Fsd.rc"], check=True)

    # Stage only complete packages. Catalog generation must see the final signed SYS bytes.
    with tempfile.TemporaryDirectory(dir=BUILD) as temp:
        stage = Path(temp)
        build_cli(compiler, vc, sdk, wdk, obj, stage)
        driver = stage / "Ext2Fsd.sys"
        pdb = obj / "Ext2Fsd.pdb"
        subprocess.run([compiler / "link.exe", "/nologo", "/driver", "/kernel",
                        "/subsystem:native,10.00", "/machine:x64", "/entry:GsDriverEntry",
                        "/nodefaultlib", "/dynamicbase", "/nxcompat", "/guard:cf",
                        "/integritycheck", "/opt:ref", "/opt:icf", "/debug:full",
                        f"/pdb:{pdb}", "/pdbaltpath:%_PDB%", f"/out:{driver}",
                        *[obj / p.with_suffix(".obj").name for p in sources], resource,
                        *[km_lib / lib for lib in ("BufferOverflowFastFailK.lib", "ntoskrnl.lib",
                                                   "hal.lib", "wmilib.lib")]], check=True)
        signing = None
        if sign_thumbprint or sign_pfx:
            identity = ["/sha1", sign_thumbprint] if sign_thumbprint else ["/f", sign_pfx]
            signing = [sdk_bin / "signtool.exe", "sign", "/fd", "SHA256", *identity]
        if signing:
            subprocess.run([*signing, driver], check=True)
            subprocess.run([*signing, stage / "ext4ctl.exe"], check=True)
        shutil.copyfile(ROOT / "package/Ext2Fsd.inf", stage / "Ext2Fsd.inf")
        subprocess.run([wdk / "bin" / KIT / "x86/Inf2Cat.exe", f"/driver:{stage}",
                        "/os:10_X64", "/uselocaltime"], check=True)
        catalog = stage / "Ext2Fsd.cat"
        if signing:
            subprocess.run([*signing, catalog], check=True)
        for item in (driver, stage / "ext4ctl.exe", stage / "Ext2Fsd.inf", catalog):
            item.replace(output / item.name)
        shutil.copyfile(pdb, output / pdb.name)
    shutil.copyfile(ROOT / "tools/Install-Ext4.ps1", output / "Install-Ext4.ps1")
    if lab_uuid:
        (output / 'LAB-512N-DO-NOT-INSTALL.txt').write_text(
            'RESEARCH BUILD: generated disposable images only.\n'
            f'Bound filesystem UUID: {lab_uuid}\n'
            'Required volume label: EXT4LAB512N_TEST\n'
            'Noncanonical padding experiment; production 512n policy remains unchanged.\n')
    print(f"Driver package: {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    signing = parser.add_mutually_exclusive_group()
    signing.add_argument("--sign-thumbprint", help="SHA-1 thumbprint of your code-signing "
                        "certificate in CurrentUser/My (signatures use SHA-256)")
    signing.add_argument("--sign-pfx", type=Path, help="Local PFX for signing a disposable guest package")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument('--lab-512n-super', metavar='UUID',
                        help='research-only build bound to one generated EXT4LAB512N_TEST filesystem UUID; isolated output')
    options = parser.parse_args()
    build(options.sign_thumbprint, options.sign_pfx, options.output_dir, options.lab_512n_super)
