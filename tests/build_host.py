"""Link the production mount and access-policy objects into the Windows host tests."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build


def build_host():
    sdk = build.windows_sdk()
    vc = build.msvc()
    wdk = build.windows_wdk(sdk)
    obj = build.BUILD / "obj/x64"
    output = build.BUILD / "tests"
    output.mkdir(parents=True, exist_ok=True)
    compiler = vc / "bin/Hostx64/x64"
    km = wdk / "Include" / build.KIT / "km"
    inc = [build.SOURCE / "include", build.SOURCE / "include/linux", km, km / "crt",
           sdk / "Include" / build.KIT / "shared", vc / "include"]
    exports = ("Ext2CheckMount", "Ext4CheckOrphanBlock", "Ext4CheckAtomicGeometry", "Ext4CheckAtaFlushResult", "Ext4CheckScsiFlushResult", "Ext2InitializeOpenPolicy", "Ext2OpenDescriptor",
               "Ext2PublicOpenAllowed", "Ext4WritableOpenAllowed", "Ext4RequiredMode", "TestWritableInode", "Ext4UserInodeNumber",
               "TestMode", "TestRange", "TestUserControl",
               "Ext2LookupIds", "Ext2InitializeUserMap", "Ext2DestroyUserMap",
               "TestResetStore", "TestProvisionLegacy", "TestFailNextSave", "TestCorruptStore", "Ext4CommitOrdered", "TestAppendInode",
               "TestReplayLinuxJournal", "Ext4SetRecoveryFlag", "Ext4FinishOrderedVolume",
               "Ext4NamespaceName", "Ext4Utf8NamesEqual", "TestUtf8Roundtrip")
    subprocess.run([compiler / "cl.exe", "/nologo", "/c", "/O2", "/Zl", "/GS-", "/Z7",
                    "/D_AMD64_", "/DAMD64", "/D_WIN64", "/D_WIN32_WINNT=0x0A00",
                    "/DNTDDI_VERSION=0x0A000008", "/D__KERNEL__", "/DUNICODE", "/D_UNICODE",
                    "/DNDEBUG", "/DWINNT=1", "/wd4996", *[f"/I{p}" for p in inc],
                   ROOT / "tests/driver_host.c", ROOT / "tests/recovery_host.c"], check=True, cwd=output)
    dll = output / "driver-checks.dll"
    lib = sdk / "Lib" / build.KIT / "um/x64"
    subprocess.run([compiler / "link.exe", "/nologo", "/dll", "/noentry", "/nodefaultlib",
                    "/opt:ref", "/guard:cf", f"/out:{dll}", *[f"/export:{name}" for name in exports],
                    output / "driver_host.obj", obj / "mountcheck.obj", obj / "super_csum.obj",
                    obj / "openpolicy.obj", obj / "ordered.obj", obj / "inode_codec.obj", obj / "recovery.obj",
                    output / "recovery_host.obj",
                    lib / "ntdll.lib", lib / "kernel32.lib",
                    vc / "lib/x64/vcruntime.lib", sdk / "Lib" / build.KIT / "ucrt/x64/ucrt.lib",
                    vc / "lib/x64/libcmt.lib"],
                   check=True, cwd=output)
    return dll
