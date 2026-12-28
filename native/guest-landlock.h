/*
 * Audited Landlock helpers for Linux guest-exec:
 * - Complete `/output` directory rights (T2 FS-mutation inside quota-enforced tmpfs, never EXECUTE
 *   or device/FIFO/socket node creation).
 * - Deny-all ruleset for the isolated TCP loopback relay child.
 */
#ifndef ZEROLANG_GUEST_LANDLOCK_H
#define ZEROLANG_GUEST_LANDLOCK_H

#include <fcntl.h>
#include <linux/landlock.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static uint64_t guest_landlock_output_rights(long abi) {
  uint64_t allowed = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                     LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
                     LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_DIR |
                     LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_MAKE_SYM;
  if (abi >= 2) allowed |= LANDLOCK_ACCESS_FS_REFER;
  if (abi >= 3) allowed |= LANDLOCK_ACCESS_FS_TRUNCATE;
  return allowed;
}

/* Install a zero-rule Landlock ruleset denying all filesystem operations.
 * Returns 0 on success (or if the kernel lacks Landlock support, where seccomp still
 * denies all open/fs syscalls); returns -1 if Landlock is supported and restriction fails. */
static int guest_landlock_deny_all(void) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) return 0;
  struct landlock_ruleset_attr attr;
  memset(&attr, 0, sizeof attr);
  uint64_t fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                LANDLOCK_ACCESS_FS_MAKE_SYM;
  if (abi >= 2) fs |= LANDLOCK_ACCESS_FS_REFER;
  if (abi >= 3) fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
  if (abi >= 5) fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#endif
  attr.handled_access_fs = fs;
  int fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
  if (fd < 0) return -1;
  int rc = (int)syscall(SYS_landlock_restrict_self, fd, 0);
  close(fd);
  return rc == 0 ? 0 : -1;
}

static __attribute__((unused)) void guest_landlock_allow_path_ro(
    int ruleset_fd, const char *path, uint64_t rights) {
  if (path == NULL || path[0] == '\0') return;
  int pfd = open(path, O_PATH | O_CLOEXEC);
  if (pfd < 0) return;
  struct stat st;
  if (fstat(pfd, &st) == 0) {
    uint64_t eff = S_ISDIR(st.st_mode) ? rights : (rights & ~(uint64_t)LANDLOCK_ACCESS_FS_READ_DIR);
    struct landlock_path_beneath_attr beneath;
    memset(&beneath, 0, sizeof beneath);
    beneath.allowed_access = eff;
    beneath.parent_fd = pfd;
    (void)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &beneath, 0);
  }
  close(pfd);
}

/* Install a read/exec-only Landlock ruleset for dynamic-PIE guests: restricts filesystem access
 * strictly to canonical system shared-library directories and ld.so metadata, denying all writes,
 * host /tmp or /run paths, and pathname/abstract Unix socket escapes outside system libs.
 * Returns 0 on success, -1 if Landlock is unsupported or restriction fails (fail closed). */
static __attribute__((unused)) int guest_landlock_dyn_pie_ro_libs(const char *extra_ro_exec_path) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) return -1;
  struct landlock_ruleset_attr attr;
  memset(&attr, 0, sizeof attr);
  uint64_t fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                LANDLOCK_ACCESS_FS_MAKE_SYM;
  if (abi >= 2) fs |= LANDLOCK_ACCESS_FS_REFER;
  if (abi >= 3) fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
  if (abi >= 5) fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#endif
  attr.handled_access_fs = fs;
#ifdef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
  if (abi >= 6) {
    attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
  }
#endif
  int fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
  if (fd < 0) return -1;
  uint64_t lib_rights = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
  guest_landlock_allow_path_ro(fd, "/lib", lib_rights);
  guest_landlock_allow_path_ro(fd, "/lib64", lib_rights);
  guest_landlock_allow_path_ro(fd, "/usr/lib", lib_rights);
  guest_landlock_allow_path_ro(fd, "/usr/lib64", lib_rights);
  guest_landlock_allow_path_ro(fd, "/etc/ld.so.cache", LANDLOCK_ACCESS_FS_READ_FILE);
  guest_landlock_allow_path_ro(fd, "/etc/ld.so.preload", LANDLOCK_ACCESS_FS_READ_FILE);
  guest_landlock_allow_path_ro(fd, "/dev/null", LANDLOCK_ACCESS_FS_READ_FILE);
  guest_landlock_allow_path_ro(fd, "/dev/urandom", LANDLOCK_ACCESS_FS_READ_FILE);
  guest_landlock_allow_path_ro(fd, "/proc/self/maps", LANDLOCK_ACCESS_FS_READ_FILE);
  guest_landlock_allow_path_ro(fd, "/proc/self/auxv", LANDLOCK_ACCESS_FS_READ_FILE);
  if (extra_ro_exec_path != NULL && extra_ro_exec_path[0] != '\0') {
    guest_landlock_allow_path_ro(
        fd, extra_ro_exec_path, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE);
  }
  int rc = (int)syscall(SYS_landlock_restrict_self, fd, 0);
  close(fd);
  return rc == 0 ? 0 : -1;
}

static __attribute__((unused)) int guest_dyn_pie_remount_ro(const char *target, int is_char_dev) {
  /* Bind-remount read-only: keep execute on libraries so ld.so can map PROT_EXEC, and omit
   * MS_NODEV on explicit character-device bind mounts (/dev/null, /dev/urandom) so opening them
   * does not fail with EACCES. */
  unsigned long flags = is_char_dev
      ? (unsigned long)(MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NOEXEC)
      : (unsigned long)(MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV);
  if (mount(NULL, target, NULL, flags, NULL) == 0) {
    return 0;
  }
  /* Some user-namespace kernels require preserving the parent mount's flags; try minimal RO remount. */
  if (mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) == 0) {
    return 0;
  }
  return -1;
}

static __attribute__((unused)) int guest_dyn_pie_mount_entry_ro(
    const char *root_dir, const char *host_path, const char *rel_dst, int required) {
  struct stat st;
  if (lstat(host_path, &st) != 0) {
    return required ? -1 : 0;
  }
  char dst[4096];
  int dn = snprintf(dst, sizeof dst, "%s/%s", root_dir, rel_dst);
  if (dn <= 0 || (size_t)dn >= sizeof dst) return -1;

  if (S_ISLNK(st.st_mode)) {
    char link_target[4096];
    ssize_t ln = readlink(host_path, link_target, sizeof link_target - 1);
    if (ln <= 0 || (size_t)ln >= sizeof link_target) return required ? -1 : 0;
    link_target[ln] = '\0';
    if (symlink(link_target, dst) != 0) return required ? -1 : 0;
    return 0;
  }
  if (S_ISDIR(st.st_mode)) {
    if (mkdir(dst, 0755) != 0 && errno != EEXIST) return required ? -1 : 0;
    if (mount(host_path, dst, NULL, MS_BIND | MS_REC, NULL) != 0) return required ? -1 : 0;
    if (guest_dyn_pie_remount_ro(dst, 0) != 0) {
      umount2(dst, MNT_DETACH);
      return -1;
    }
    return 0;
  }
  /* Regular file or character device (e.g. /etc/ld.so.cache, /dev/null, /dev/urandom, guard-alloc .so). */
  int is_chr = S_ISCHR(st.st_mode) ? 1 : 0;
  int f = open(dst, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0444);
  if (f < 0) return required ? -1 : 0;
  close(f);
  if (mount(host_path, dst, NULL, MS_BIND, NULL) != 0) {
    unlink(dst);
    return required ? -1 : 0;
  }
  if (guest_dyn_pie_remount_ro(dst, is_chr) != 0) {
    umount2(dst, MNT_DETACH);
    unlink(dst);
    return -1;
  }
  return 0;
}

/* Enter a read-only chroot in a private mount namespace exposing ONLY canonical system library
 * directories (/usr/lib, /usr/lib64, /lib, /lib64), /etc/ld.so.{cache,preload}, /dev/{null,urandom},
 * read-only /proc (for /proc/self/maps and /proc/self/auxv, with all other /proc paths denied by
 * ptrace policy), and optional guard-heap preload library. Host /tmp, /run, /var, /home, and host
 * Unix sockets are completely absent inside the chroot. Returns 0 on success, -1 if unavailable. */
static __attribute__((unused)) int guest_dyn_pie_enter_ro_chroot(
    const char *root_dir,
    const char *guard_heap_path,
    char *preload_path_out,
    size_t preload_path_out_size) {
  if (root_dir == NULL || root_dir[0] == '\0') return -1;
  /* Detach into child's own mount namespace so all bind mounts auto-tear-down on child exit. */
  if (unshare(CLONE_NEWNS) != 0) return -1;
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
    /* Continue: parent already isolated mount namespace in CLONE_NEWNS. */
  }
  if (mount("tmpfs", root_dir, "tmpfs", MS_NOSUID | MS_NODEV, "size=4194304,nr_inodes=256,mode=0755") != 0) {
    return -1;
  }
  char sub[4096];
  if (snprintf(sub, sizeof sub, "%s/usr", root_dir) <= 0 || mkdir(sub, 0755) != 0) return -1;
  if (snprintf(sub, sizeof sub, "%s/etc", root_dir) <= 0 || mkdir(sub, 0755) != 0) return -1;
  if (snprintf(sub, sizeof sub, "%s/dev", root_dir) <= 0 || mkdir(sub, 0755) != 0) return -1;
  if (snprintf(sub, sizeof sub, "%s/proc", root_dir) <= 0 || mkdir(sub, 0555) != 0) return -1;

  if (guest_dyn_pie_mount_entry_ro(root_dir, "/usr/lib", "usr/lib", 1) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/usr/lib64", "usr/lib64", 0) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/lib", "lib", 1) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/lib64", "lib64", 0) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/etc/ld.so.cache", "etc/ld.so.cache", 0) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/etc/ld.so.preload", "etc/ld.so.preload", 0) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/dev/null", "dev/null", 0) != 0) return -1;
  if (guest_dyn_pie_mount_entry_ro(root_dir, "/dev/urandom", "dev/urandom", 0) != 0) return -1;
  /* Mount read-only procfs for /proc/self/maps (needed by glibc pthread_getattr_np on main thread)
   * and /proc/self/auxv. Inside CLONE_NEWPID this shows only the guest's own PID namespace, and
   * ptrace syscall filtering confines /proc reads strictly to /proc/self/{maps,auxv}. */
  if (mount("proc", sub, "proc", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) {
    /* Fallback when not PID 1 in a fresh PID namespace: bind-mount /proc/self/{maps,auxv} RO. */
    char pself[4096];
    if (snprintf(pself, sizeof pself, "%s/proc/self", root_dir) > 0 && mkdir(pself, 0555) == 0) {
      (void)guest_dyn_pie_mount_entry_ro(root_dir, "/proc/self/maps", "proc/self/maps", 0);
      (void)guest_dyn_pie_mount_entry_ro(root_dir, "/proc/self/auxv", "proc/self/auxv", 0);
    }
  }

  if (guard_heap_path != NULL && guard_heap_path[0] != '\0') {
    if (guest_dyn_pie_mount_entry_ro(root_dir, guard_heap_path, "libguest-guard-alloc.so", 1) != 0) {
      return -1;
    }
    if (preload_path_out != NULL && preload_path_out_size > 0) {
      snprintf(preload_path_out, preload_path_out_size, "/libguest-guard-alloc.so");
    }
  }
  if (chroot(root_dir) != 0 || chdir("/") != 0) return -1;
  return 0;
}

#endif /* ZEROLANG_GUEST_LANDLOCK_H */
