/* SPDX-License-Identifier: GPL-2.0-only
 * Minimal root-filesystem PID1 test, not a Linux Mint desktop/init system.
 * Compiled statically inside WSL; executed only after cold QEMU kernel boot. */
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/utsname.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <grp.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char line[] = "Independent stock Linux journal recovery fixture.\n";
static const char append[] = "Windows mapped UID1000 append after Linux replay\n";
static const char created[] = "Created by mapped Windows UID1000\n";
static const unsigned char expected_uuid[16] = {
    0x0c,0x3f,0x6d,0xb2,0xe5,0x20,0x4a,0x63,0x8f,0xbd,0xb0,0x36,0xf0,0x8b,0xd5,0x21};

static void fail(const char *message)
{
    printf("EXT4_COLD_BOOT_FAIL %s errno=%d\n", message, errno);
    fflush(stdout); sync(); reboot(RB_POWER_OFF);
    for (;;) pause();
}
static void require(int value, const char *message) { if (!value) fail(message); }
static size_t read_file(const char *path, char *buffer, size_t capacity)
{
    int fd = open(path, O_RDONLY); size_t length = 0;
    require(fd >= 0, path);
    while (length < capacity) {
        ssize_t got = read(fd, buffer + length, capacity - length);
        require(got >= 0, "read");
        if (!got) break;
        length += (size_t)got;
    }
    require(close(fd) == 0, "close-read");
    return length;
}
static void identity(const char *path, unsigned uid, unsigned gid, unsigned mode)
{
    struct stat value;
    require(stat(path, &value) == 0, path);
    require(value.st_uid == uid && value.st_gid == gid && (value.st_mode & 07777) == mode,
            "inode-owner-group-mode");
    printf("EXT4_INODE path=%s uid=%u gid=%u mode=%04o bytes=%lld\n", path,
           (unsigned)value.st_uid, (unsigned)value.st_gid, (unsigned)value.st_mode & 07777,
           (long long)value.st_size);
}

int main(void)
{
    char command[4096] = {0}, data[8192], *device;
    unsigned char uuid[16]; struct stat root, block;
    struct statfs fs; struct utsname kernel;
    size_t bytes, expected = (sizeof(line) - 1) * 61, index;
    int windows, fd, status; pid_t child;
    setvbuf(stdout, NULL, _IONBF, 0);
    require(getpid() == 1, "not-PID1");
    require(uname(&kernel) == 0, "uname");
    printf("EXT4_KERNEL release=%s machine=%s pid=%d\n", kernel.release, kernel.machine, getpid());
    read_file("/proc/cmdline", command, sizeof(command) - 1);
    windows = strstr(command, "expect_windows=1") != NULL;
    device = strstr(command, "fixture_device=");
    require(device != NULL, "missing-device"); device += strlen("fixture_device=");
    if (strchr(device, ' ')) *strchr(device, ' ') = 0;
    require(stat("/", &root) == 0 && stat(device, &block) == 0 && S_ISBLK(block.st_mode), "root-device-stat");
    require(root.st_dev == block.st_rdev, "root-is-not-fixture-device");
    require(statfs("/", &fs) == 0 && (unsigned long)fs.f_type == 0xef53, "root-is-not-ext4");
    fd = open(device, O_RDONLY); require(fd >= 0, "open-root-device");
    require(pread(fd, uuid, 16, 1024 + 104) == 16 && !memcmp(uuid, expected_uuid, 16), "root-uuid");
    require(close(fd) == 0, "close-root-device");
    identity("/linux-committed", 1000, 1000, 0640);
    identity("/mapped-home", 1000, 1000, 0700);
    identity("/root-only.txt", 0, 0, 0600);
    identity("/boot/vmlinuz-linux", 0, 0, 0644);
    identity("/boot/initramfs-linux", 0, 0, 0644);
    child = fork(); require(child >= 0, "boot-hash-fork");
    if (!child) {
        execl("/bin/busybox", "busybox", "sha256sum", "-c", "/boot/expected.sha256", (char *)NULL);
        _exit(20);
    }
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "boot-file-SHA256");
    bytes = read_file("/linux-committed", data, sizeof(data));
    if (windows) expected += sizeof(append) - 1;
    require(bytes == expected, "replayed-file-length");
    for (index = 0; index < 61; ++index)
        require(!memcmp(data + index * (sizeof(line) - 1), line, sizeof(line) - 1), "replayed-Linux-bytes");
    if (windows) {
        require(!memcmp(data + (sizeof(line) - 1) * 61, append, sizeof(append) - 1), "Windows-append-bytes");
        identity("/mapped-home/windows-created.txt", 1000, 1000, 0644);
        bytes = read_file("/mapped-home/windows-created.txt", data, sizeof(data));
        require(bytes == sizeof(created) - 1 && !memcmp(data, created, bytes), "Windows-create-bytes");
    }
    child = fork(); require(child >= 0, "fork");
    if (!child) {
        if (setgroups(0, NULL) || setgid(1000) || setuid(1000)) _exit(10);
        if (getuid() != 1000 || geteuid() != 1000 || getgid() != 1000 || getegid() != 1000 || getgroups(0, NULL) != 0) _exit(13);
        printf("EXT4_LINUX_IDENTITY ruid=%u euid=%u rgid=%u egid=%u supplementary_groups=%d\n",
               (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid(), (unsigned)getegid(), getgroups(0, NULL));
        fd = open("/root-only.txt", O_RDONLY);
        if (fd >= 0 || errno != EACCES) _exit(11);
        fd = open("/mapped-home/linux-uid1000.txt", O_CREAT | O_EXCL | O_WRONLY, 0600);
        const char message[] = "Linux UID1000 wrote after boot\n";
        if (fd < 0 || write(fd, message, sizeof(message) - 1) != sizeof(message) - 1 || fsync(fd) || close(fd)) _exit(12);
        _exit(0);
    }
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "numeric-UID1000-write-and-denial");
    identity("/mapped-home/linux-uid1000.txt", 1000, 1000, 0600);
    sync();
    require(mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY, NULL) == 0, "read-only-clean-root");
    printf("EXT4_COLD_BOOT_PASS uuid=0c3f6db2-e520-4a63-8fbd-b036f08bd521 pid=1 root=ext4 windows=%d bytes=%zu numeric_uid=1000 numeric_gid=1000\n", windows, expected);
    fflush(stdout); reboot(RB_POWER_OFF);
    fail("poweroff-returned");
}
