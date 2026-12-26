/*
 * Audited Landlock helpers for Linux guest-exec:
 * - Complete `/output` directory rights (T2 FS-mutation inside quota-enforced tmpfs, never EXECUTE
 *   or device/FIFO/socket node creation).
 * - Deny-all ruleset for the isolated TCP loopback relay child.
 */
#ifndef ZEROLANG_GUEST_LANDLOCK_H
#define ZEROLANG_GUEST_LANDLOCK_H

#include <linux/landlock.h>
#include <stdint.h>
#include <string.h>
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

#endif /* ZEROLANG_GUEST_LANDLOCK_H */
