# Mapped Windows writes followed by a Linux root boot

This procedure tests a generated 64 MiB ext4 root, a native Windows mount with ordinary mapped-user writes, and a separate cold Ubuntu kernel boot from the resulting filesystem. It uses the UUID-bound checksummed-512n research driver. The standard driver retains its checksummed-512n read-only policy. Use only generated images under `build`; no existing Linux installation is an input.

The Linux boot loads an official kernel and a generated initramfs directly with QEMU, mounts the ext4 fixture, and switches to its static test PID1. It checks numeric ownership, modes, file contents and unprivileged Linux access. A separately extracted official GRUB filesystem reader checks the boot-file bytes. EFI execution, GRUB boot execution and a desktop distribution boot are outside this test.

## Prepare the shared test environment

Follow the [Windows build and disposable guest setup](../README.md#build-and-install-in-a-test-guest). The replay runner requires the initial `qemu_lab.py` read-only suite to have reached `Complete`, plus its generated `build/tests/ext4-native.vhd`, offline Windows base, QEMU/WHPX, Python runtime and locally generated guest signing identity. Retain these shared inputs until the replay and any other consumers finish. Never copy the local private signing key or guest credentials into a public package.

The Linux preparation/oracles use an Ubuntu 24.04 environment named `Ubuntu` in WSL. This is test tooling; Windows filesystem access in the guest uses the native driver. The scripts require e2fsprogs, util-linux, device-mapper, GCC with static libc, kmod, gpgv, the Ubuntu archive keyring and authenticated APT metadata. The media helper extracts packages under `build` and does not install them. Its current archive verification expects the standard `archive.ubuntu.com` Noble updates metadata.

## Generate the Linux input

Run the following from the checkout in that Linux environment. The directory must be new. The package versions shown are the explicitly supported preparation profile; unavailable versions must be obtained from an authenticated Ubuntu archive or the profile must be updated and revalidated.

```bash
set -eu
repo="$PWD"
media="$repo/build/research/mapped-boot"
mkdir -p "$repo/build/research"
mkdir "$media"
sudo apt-get update
cd "$media"
apt-get download linux-image-6.8.0-149-generic=6.8.0-149.149 \
  linux-modules-6.8.0-149-generic=6.8.0-149.149 busybox-static=1:1.36.1-6ubuntu3.1
sudo unshare --mount --propagation private python3 "$repo/tests/prepare_cold_boot.py" media "$media"
apt-get download grub-common=2.12-1ubuntu7.3
sudo unshare --mount --propagation private python3 "$repo/tests/prepare_cold_boot.py" grub "$media"
sudo unshare --mount --propagation private python3 "$repo/tests/prepare_cold_boot.py" fixture "$media" --fixture-name fixture-final
```

Use the signed `linux-image` package above and its matching modules package. The latter establishes which filesystem/block drivers are built into that kernel. Download GRUB after the `media` step: that step consumes all `.deb` files present. Provenance reports record package and media hashes; extracted package trees and consumed downloads are removed.

The generated `fixture-final/kernel-matched-crash.raw` contains a real Linux ext4/JBD2 transaction captured after file and directory `fsync`, followed by a no-flush device-mapper cut. `inputs.json` records its digest, feature flags and boot-file digests. The fixture has a private UID/GID `1000:1000` home, a mode-`0640` committed file and synthetic account names. Its fixed filesystem UUID is `0c3f6db2-e520-4a63-8fbd-b036f08bd521`; this identifies the generated test profile.

## Build and run the native Windows stage

From Windows PowerShell in the checkout, build a separate research package using the local guest identity prepared above. Keep the output inside the builder's UUID-specific lab directory:

```powershell
$package = 'build/lab512n-0c3f6db2e5204a638fbdb036f08bd521/mapped-boot'
python tools/build.py --lab-512n-super 0c3f6db2-e520-4a63-8fbd-b036f08bd521 --sign-pfx build/vm/guest-signing.pfx --output-dir $package
python tests/guest/qemu_lab512n_replay.py --run-name mapped-boot --input-dir build/research/mapped-boot/fixture-final --case kernel-matched --package-dir $package --create --handoff-boot
```

The guarded guest wrapper installs and mounts as administrator, then runs the actual append/create/flush and cold-read checks through a new non-admin mapped account. It checks the process token's elevation and administrator membership. A separate unmapped non-admin account must receive access denied for both read and write opens of the mode-`0640` file. The host requires exactly the expected role/phase records from both Windows boots. Installed driver bytes must match the pinned research package.

The subsequent independent Linux oracle checks exact bytes, UID/GID `1000:1000`, original mode `0640`, new-file mode `0644` and one link, boot-file hashes, Linux writes and strict fsck before and after the Linux mount. No Windows SID or mapping database is needed by Linux. This oracle works on a separate copy; the retained handoff remains the Windows result.

## Cold boot the Windows result

After the replay runner succeeds and writes its terminal handoff receipt:

```powershell
python tests/guest/qemu_linux_root_boot.py --media build/research/mapped-boot --source build/vm/standalone/lab512n-replay-runs/mapped-boot/fixture.vhd --run-name post-windows --windows --handoff
```

The consumer verifies the producer receipt, clones the recorded bytes, checks the official media hashes and performs strict fsck/GRUB-reader checks before and after the cold boot. PID1 must prove that the fixture is the actual ext4 root, verify both boot payloads and Windows-written contents, then clear supplementary groups and run as real/effective UID/GID `1000:1000`. That child must fail to read a root-only file and must create and sync its own mode-`0600` file. The root is remounted read-only before poweroff.

Success requires `replay-result.json` with `result: "passed"`, all four limited-token records in `limited-token-results.json`, `linux-replay-result.json`, and `post-windows/report.json` with `result: "pass"` and passing before/after oracles. Commands and source checks alone are not a completed run. Inspect failures and retained logs rather than treating a QEMU exit or a single serial marker as sufficient evidence.

The replay runner removes its stopped run-owned Windows overlays and media, retaining only the declared final VHD. The boot consumer removes that handoff and its private clone after their last check, including terminal failures after confirmed guest exit. An uncertain guest exit retains the image and ownership lock. Remove the remaining generated source image, kernel/initramfs and shared VM/media only after every dependent check has finished; keep the small reports and hashes. [Test image lifecycle](test-images.md)

An optional host-adapter baseline can be prepared with `python tests/recover_cold_boot_source.py build/research/mapped-boot`, then booted using `--source build/research/mapped-boot/fixture-final/source-recovered.raw --run-name baseline` without `--windows` or `--handoff`. That baseline exercises compiled recovery through host buffers; the two-boot Windows stage above supplies the mounted-driver evidence.

## Recorded results

The completed mounted stage is `linux-root-mapped-v1`. Its installed native research driver matched package SHA-256 `b058c3148bdeca9fcebf6faea4eff5be14a4bad64fc04b6a480247ce7228998c`. The generated disk reported 512-byte logical and physical sectors. Both cold Windows boots passed the required mapped and unmapped non-admin checks: the mapped account used UID/GID `1000:1000`, appended and flushed 49 bytes, created and flushed its own file, and read the same contents after restart. Each unmapped read/write attempt returned Win32 error 5. All four recorded tokens were non-elevated and had no enabled administrator membership.

The independent stock Linux handoff passed strict `e2fsck -fn` before mounting and after a read/write mount and clean unmount. It verified the committed file's contents, owner `1000:1000` and mode `0640`, the mapped user's new file with mode `0644`, and both boot-file hashes. The native run preserved the original ext4 feature flags, UUID and label, plus the generated disk's GPT/boot area outside the partition and VHD footer. Local evidence remains under `build/vm/standalone/lab512n-replay-runs/linux-root-mapped-v1/` in `replay-result.json`, `limited-token-results.json` and `linux-replay-result.json`. [Windows runner](../tests/guest/qemu_lab512n_replay.py)

The post-Windows cold Linux root boot also passed. Its input VHD digest matched the Windows producer receipt, and the pre-boot partition digest matched the Windows result. The official Ubuntu `6.8.0-149-generic` kernel mounted that partition as ext4 and switched to its static PID1. PID1 verified the 3,099-byte appended file, the 34-byte Windows-created file, their numeric owners and modes, and both `/boot` payload hashes. A child cleared supplementary groups, became real/effective UID/GID `1000:1000`, failed to read the mode-`0600` root-only file, and created and synced a 31-byte mode-`0600` file. The guest exited successfully after remounting the root read-only. Strict fsck and independent official GRUB filesystem-reader hashes passed before and after the boot.

The local cold-boot report is `build/research/linux-cold-boot-v1/post-windows/report.json`; serial output and the before/after oracle reports are retained alongside it. The generated images, handoff VHD and temporary boot media were removed after their final checks. [Cold Linux runner](../tests/guest/qemu_linux_root_boot.py) · [PID1 assertions](../tests/cold_boot_init.c) · [Independent filesystem/GRUB oracle](../tests/cold_boot_oracle.py)

This passing native-driver round trip covers one generated fixture with emulated storage. It does not establish a general physical-disk or desktop-distribution boot claim, and it did not execute EFI or GRUB. The standard package still refuses writable checksummed-512n admission, and this result uses the noncanonical, UUID-bound research path described in [the 512n design notes](checksummed-512n.md).
