/*
 * Audited 64-bit seccomp-BPF argument guards and segmented filter emitter for Linux guest-exec.
 *
 * Every guard validates BOTH 32-bit halves (lo + hi, little-endian) of every 64-bit
 * `struct seccomp_data.args[i]` register value so upper-32-bit truncation cannot bypass policy.
 * Plain syscalls are emitted in bounded segments (<= 240 JEQs per local RET_ALLOW) and every
 * guarded syscall carries its own local RET_ALLOW / RET_TRAP exits, eliminating 8-bit jump
 * overflow up to MAX_FILTER_INSNS (1024).
 */
#ifndef ZEROLANG_GUEST_SECCOMP_GUARDS_H
#define ZEROLANG_GUEST_SECCOMP_GUARDS_H

#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#ifdef __x86_64__
#include <asm/prctl.h>
#endif

#ifndef F_DUPFD_CLOEXEC
#define F_DUPFD_CLOEXEC 1030
#endif
#ifndef MADV_FREE
#define MADV_FREE 8
#endif
#ifndef MADV_HUGEPAGE
#define MADV_HUGEPAGE 14
#endif
#ifndef MADV_NOHUGEPAGE
#define MADV_NOHUGEPAGE 15
#endif
#ifndef MADV_DONTDUMP
#define MADV_DONTDUMP 16
#endif
#ifndef ARCH_SET_FS
#define ARCH_SET_FS 0x1002U
#endif
#ifndef ARCH_GET_FS
#define ARCH_GET_FS 0x1003U
#endif

/* Safe non-escaping `fcntl(fd, cmd, ...)` command allowlist (blocks F_SETOWN/F_SETSIG/F_SETLEASE/F_ADD_SEALS). */
static const uint32_t ALLOWED_FCNTL_CMDS[] = {
    (uint32_t)F_DUPFD,
    (uint32_t)F_GETFD,
    (uint32_t)F_SETFD,
    (uint32_t)F_GETFL,
    (uint32_t)F_SETFL,
    (uint32_t)F_DUPFD_CLOEXEC,
};
#define ALLOWED_FCNTL_COUNT ((sizeof ALLOWED_FCNTL_CMDS) / sizeof ALLOWED_FCNTL_CMDS[0])

/* Safe non-escaping `ioctl(fd, req, ...)` request allowlist (explicitly blocks TIOCSTI 0x5412 & tty injection). */
static const uint32_t ALLOWED_IOCTL_REQS[] = {
    (uint32_t)TCGETS,
    (uint32_t)TIOCGWINSZ,
    (uint32_t)FIONREAD,
    (uint32_t)FIONBIO,
    (uint32_t)FIONCLEX,
    (uint32_t)FIOCLEX,
};
#define ALLOWED_IOCTL_COUNT ((sizeof ALLOWED_IOCTL_REQS) / sizeof ALLOWED_IOCTL_REQS[0])

/* Safe `madvise(addr, len, advice)` allowlist (blocks MADV_HWPOISON / MADV_SOFT_OFFLINE). */
static const uint32_t ALLOWED_MADVISE_ADVICES[] = {
    (uint32_t)MADV_NORMAL,
    (uint32_t)MADV_RANDOM,
    (uint32_t)MADV_SEQUENTIAL,
    (uint32_t)MADV_WILLNEED,
    (uint32_t)MADV_DONTNEED,
    (uint32_t)MADV_FREE,
    (uint32_t)MADV_HUGEPAGE,
    (uint32_t)MADV_NOHUGEPAGE,
    (uint32_t)MADV_DONTDUMP,
};
#define ALLOWED_MADVISE_COUNT ((sizeof ALLOWED_MADVISE_ADVICES) / sizeof ALLOWED_MADVISE_ADVICES[0])

#ifdef SYS_arch_prctl
static const uint32_t ALLOWED_ARCH_PRCTL_CODES[] = {
    (uint32_t)ARCH_SET_FS,
    (uint32_t)ARCH_GET_FS,
};
#define ALLOWED_ARCH_PRCTL_COUNT ((sizeof ALLOWED_ARCH_PRCTL_CODES) / sizeof ALLOWED_ARCH_PRCTL_CODES[0])

/* Dynamic-PIE binaries run the host glibc dynamic linker (ld-linux-x86-64.so.2) before main(),
 * which probes/configures Intel CET / shadow-stack and XSAVE feature state via arch_prctl on
 * newer kernels/CPUs (e.g. Ubuntu 26.04 / Linux 6.14+). Allow only TLS (FS), read-only feature
 * queries, and glibc CET/SHSTK startup codes; deny ARCH_SET_GS, ARCH_SET_CPUID, ARCH_MAP_VDSO_*,
 * ARCH_SHSTK_UNLOCK, and any unknown code fail-closed. */
static __attribute__((unused)) int is_dyn_pie_arch_prctl_allowed(uint64_t code) {
  switch (code) {
    case (uint64_t)ARCH_SET_FS:
    case (uint64_t)ARCH_GET_FS:
    case 0x1021ULL: /* ARCH_GET_XCOMP_SUPP */
    case 0x1022ULL: /* ARCH_GET_XCOMP_PERM */
    case 0x3001ULL: /* ARCH_CET_STATUS */
    case 0x3002ULL: /* ARCH_CET_DISABLE */
    case 0x3003ULL: /* ARCH_CET_LOCK */
    case 0x4001ULL: /* ARCH_GET_UNTAG_MASK */
    case 0x4003ULL: /* ARCH_GET_MAX_TAG_BITS */
    case 0x5001ULL: /* ARCH_SHSTK_ENABLE */
    case 0x5002ULL: /* ARCH_SHSTK_DISABLE */
    case 0x5003ULL: /* ARCH_SHSTK_LOCK */
    case 0x5005ULL: /* ARCH_SHSTK_STATUS */
      return 1;
    default:
      return 0;
  }
}
#endif

static void bpf_emit(size_t *kp, struct sock_filter insn) {
  if (*kp >= MAX_FILTER_INSNS) _exit(120);
  g_filter[(*kp)++] = insn;
}

/* Emit a segmented list of `nr == table[i]` checks jumping to a local return verdict. */
static void bpf_emit_nr_list(size_t *kp, const int *nrs, int count, uint32_t ret_action) {
  const int CHUNK = 200;
  for (int base = 0; base < count; base += CHUNK) {
    int n = count - base;
    if (n > CHUNK) n = CHUNK;
    for (int i = 0; i < n; i++) {
      /* On match, skip remaining (n - 1 - i) JEQs + the 1-insn JA bypass to hit RET. */
      uint8_t jt = (uint8_t)((n - 1 - i) + 1);
      bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nrs[base + i], jt, 0));
    }
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JA, 1, 0, 0));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_action));
  }
}

/*
 * Emit a 64-bit allowlist guard for `nr` on `args[arg_idx]`:
 *   require hi32(args[arg_idx]) == 0 AND lo32(args[arg_idx]) in allow_vals[0..count-1].
 * Reloads `nr` is unnecessary because any non-matching `nr` skips straight past the block.
 */
static void bpf_emit_u64_allowlist_guard(
    size_t *kp,
    int nr,
    uint32_t arg_offset,
    const uint32_t *allow_vals,
    size_t count) {
  /* Block length after JEQ nr:
   *   LD hi (1) + JEQ 0 (1) + LD lo (1) + count * JEQ (count) + RET_TRAP (1) + RET_ALLOW (1)
   *   = count + 5 instructions. */
  if (count > 240) _exit(120);
  uint8_t skip = (uint8_t)(count + 5);
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, skip));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset + 4));
  /* If hi != 0, jump to RET_TRAP (skipping LD lo + count JEQs = count + 1). */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, (uint8_t)(count + 1)));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset));
  for (size_t i = 0; i < count; i++) {
    /* On match, jump to RET_ALLOW (past remaining (count - 1 - i) JEQs + RET_TRAP). */
    uint8_t jt = (uint8_t)((count - 1 - i) + 1);
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, allow_vals[i], jt, 0));
  }
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/*
 * Emit a 64-bit guard for `open`/`openat` flags (`args[arg_idx]`):
 *   - hi32(flags) != 0 -> SECCOMP_RET_TRAP
 *   - if `reject_opath` and (lo32 & O_PATH) != 0 -> SECCOMP_RET_TRAP (Landlock-only boundary)
 *   - if `write_reject_mask != 0` and (lo32 & write_reject_mask) != 0 -> SECCOMP_RET_ERRNO | EROFS
 *   - otherwise -> SECCOMP_RET_ALLOW
 */
static void bpf_emit_open_guard(
    size_t *kp,
    int nr,
    uint32_t arg_offset,
    int reject_opath,
    uint32_t write_reject_mask) {
  /* Body after JEQ nr:
   *   LD hi (1) + JEQ 0 (1) + RET_TRAP (1) + LD lo (1)
   *   + [if reject_opath: JSET O_PATH (1) + RET_TRAP (1)]
   *   + [if write_reject_mask: JSET mask (1) + RET_EROFS (1)]
   *   + RET_ALLOW (1)
   */
  uint8_t body = (uint8_t)(4 + (reject_opath ? 2 : 0) + (write_reject_mask != 0 ? 2 : 0) + 1);
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, body));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset));
  if (reject_opath) {
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)O_PATH, 0, 1));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  }
  if (write_reject_mask != 0) {
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, write_reject_mask, 0, 1));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EROFS & SECCOMP_RET_DATA)));
  }
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/*
 * Emit a 64-bit reject-mask guard for `nr` on `args[arg_idx]`:
 *   trap whenever hi32(args[arg_idx]) != 0 OR (lo32(args[arg_idx]) & reject_mask) != 0.
 */
static int g_coverage_mode = 0;

static void bpf_emit_u64_reject_mask_guard(
    size_t *kp,
    int nr,
    uint32_t arg_offset,
    uint32_t reject_mask) {
  /* After JEQ nr: LD hi (1) + JEQ 0 (1) + LD lo (1) + JSET mask (1) + RET_TRAP (1) + RET_ALLOW (1) = 6 */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 6));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, reject_mask, 0, 1));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/*
 * Emit a 64-bit `socketpair(AF_UNIX, SOCK_STREAM[|SOCK_NONBLOCK|SOCK_CLOEXEC], 0, sv)` guard.
 * Restricting `socketpair` strictly to connected `SOCK_STREAM` pairs prevents creating an
 * `AF_UNIX` `SOCK_DGRAM` socket that could later `connect()` or `sendto()` a host UNIX datagram
 * socket exposed inside a read-only fixture.
 */
static void bpf_emit_socketpair_guard(size_t *kp, int nr) {
  /* Body after JEQ nr = 15 instructions (indices 1..15, RET_TRAP at 14, RET_ALLOW at 15). */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 15));
  /* 1-2: args[0] hi == 0 */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 11));
  /* 3-4: args[0] lo == AF_UNIX */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX, 0, 9));
  /* 5-6: args[1] hi == 0 */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 7));
  /* 7-9: (args[1] lo & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) == SOCK_STREAM */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~(uint32_t)(SOCK_NONBLOCK | SOCK_CLOEXEC)));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 0, 4));
  /* 10-11: args[2] hi == 0 */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
  /* 12-13: args[2] lo == 0 */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  /* 14-15 */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/* Emit a 64-bit thread-only `clone(flags, ...)` guard. */
static void bpf_emit_clone_guard(size_t *kp) {
  /* After JEQ nr: LD hi (1) + JEQ 0 (1) + LD lo (1) + AND req (1) + JEQ req (1) +
   *               LD lo (1) + JSET forbid (1) + RET_TRAP (1) + RET_ALLOW (1) = 9 */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_clone, 0, 9));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, CLONE_REQUIRED_FLAGS));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, CLONE_REQUIRED_FLAGS, 0, 2));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_FORBIDDEN_FLAGS, 0, 1));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

#ifdef SYS_tgkill
/* Emit a 64-bit self-process `tgkill(tgid, tid, sig)` guard. */
static void bpf_emit_tgkill_guard(size_t *kp, uint32_t self_pid, int multi_thread) {
  if (multi_thread) {
    /* After JEQ nr: LD a0 hi (1) + JEQ 0 (1) + LD a0 lo (1) + JEQ self (1) + RET_TRAP (1) + RET_ALLOW (1) = 6 */
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_tgkill, 0, 6));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_pid, 1, 0));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  } else {
    /* Single-thread: require both args[0] == self_pid AND args[1] == self_pid (64-bit). Total after JEQ nr = 10 */
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_tgkill, 0, 10));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 6));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_pid, 0, 4));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4));
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])));
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_pid, 1, 0));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  }
}
#endif

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

/*
 * 64-bit `socket(domain, type, protocol)` guard:
 * - hi32(domain)==0 && lo32(domain) in { AF_INET, AF_INET6 }
 *   (AF_UNIX is excluded under --net so a guest cannot connect() to a host UNIX socket
 *    exposed inside a read-only bind-mounted fixture; anonymous IPC uses socketpair(AF_UNIX).)
 * - hi32(type)==0 && (lo32(type) & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) == SOCK_STREAM
 *   (SOCK_DGRAM/UDP is excluded so every socket created via socket() is bounded by per-netns
 *    tcp_rmem/tcp_wmem and somaxconn caps rather than global rmem_default/wmem_default.)
 * - hi32(protocol)==0 && lo32(protocol) in { 0, IPPROTO_TCP }
 * Blocks AF_UNIX, SOCK_DGRAM, AF_NETLINK, AF_PACKET, SOCK_RAW, SOCK_PACKET, etc.
 */
static void bpf_emit_socket_guard(size_t *kp, int nr) {
  /* Body after JEQ nr:
   *   a0: LD hi (1) + JEQ 0 (1) + RET_TRAP (1) + LD lo (1) + JEQ AF_INET (1) + JEQ AF_INET6 (1) + RET_TRAP (1) = 7
   *   a1: LD hi (1) + JEQ 0 (1) + RET_TRAP (1) + LD lo (1) + AND ~flags (1) + JEQ STREAM (1) + RET_TRAP (1) = 7
   *   a2: LD hi (1) + JEQ 0 (1) + RET_TRAP (1) + LD lo (1) + JEQ 0 (1) + JEQ TCP (1) + RET_TRAP (1) + RET_ALLOW (1) = 8
   *   Total = 22 instructions! */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 22));
  /* domain */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET, 2, 0));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET6, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  /* type */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~(uint32_t)(SOCK_NONBLOCK | SOCK_CLOEXEC)));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  /* protocol */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)IPPROTO_TCP, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

static const uint32_t ALLOWED_SOL_SOCKET_OPTS[] = {
    SO_REUSEADDR,
#ifdef SO_REUSEPORT
    SO_REUSEPORT,
#endif
    SO_KEEPALIVE,
    SO_RCVTIMEO,
    SO_SNDTIMEO,
    SO_LINGER,
    SO_OOBINLINE,
};
#define ALLOWED_SOL_SOCKET_COUNT ((sizeof ALLOWED_SOL_SOCKET_OPTS) / sizeof ALLOWED_SOL_SOCKET_OPTS[0])

static const uint32_t ALLOWED_TCP_OPTS[] = {
    TCP_NODELAY,
#ifdef TCP_KEEPIDLE
    TCP_KEEPIDLE,
#endif
#ifdef TCP_KEEPINTVL
    TCP_KEEPINTVL,
#endif
#ifdef TCP_KEEPCNT
    TCP_KEEPCNT,
#endif
#ifdef TCP_QUICKACK
    TCP_QUICKACK,
#endif
};
#define ALLOWED_TCP_COUNT ((sizeof ALLOWED_TCP_OPTS) / sizeof ALLOWED_TCP_OPTS[0])

/*
 * 64-bit `listen(fd, backlog)` guard:
 * - hi32(backlog) == 0 && lo32(backlog) <= 4096 (blocks negative / absurd 64-bit values while
 *   permitting standard SOMAXCONN=4096; the kernel clamps the actual queue to netns somaxconn=8).
 */
static void bpf_emit_listen_guard(size_t *kp, int nr) {
  /* Body after JEQ nr: LD hi (1) + JEQ 0 (1) + LD lo (1) + JGT 4096 (1) + RET_TRAP (1) + RET_ALLOW (1) = 6 */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 6));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 4096u, 0, 1));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/*
 * 64-bit `setsockopt(fd, level, optname, ...)` allowlist guard:
 * - hi32(level)==0 && hi32(optname)==0
 * - (SOL_SOCKET, ALLOWED_SOL_SOCKET_OPTS) | (IPPROTO_TCP, ALLOWED_TCP_OPTS) | (IPPROTO_IPV6, IPV6_V6ONLY)
 * Blocks SO_ATTACH_BPF, SO_ATTACH_FILTER, SO_BINDTODEVICE, and all unlisted options.
 */
static void bpf_emit_setsockopt_guard(size_t *kp, int nr) {
  /* Precompute exact instruction count after JEQ nr:
   *   header: LD a1+4 (1) + JEQ 0 (1) + TRAP (1) + LD a2+4 (1) + JEQ 0 (1) + TRAP (1) + LD a1 (1) = 7
   *   SOL_SOCKET block: JEQ SOL_SOCKET (1) + LD a2 (1) + ALLOWED_SOL_SOCKET_COUNT JEQs + TRAP (1) + ALLOW (1) = 4 + ALLOWED_SOL_SOCKET_COUNT
   *   TCP block:        JEQ IPPROTO_TCP (1) + LD a2 (1) + ALLOWED_TCP_COUNT JEQs + TRAP (1) + ALLOW (1) = 4 + ALLOWED_TCP_COUNT
   *   IPV6 block:       JEQ IPPROTO_IPV6 (1) + LD a2 (1) + JEQ IPV6_V6ONLY (1) + TRAP (1) + ALLOW (1) = 5
   *   default:          TRAP (1)
   */
  uint8_t sol_body = (uint8_t)(1 + ALLOWED_SOL_SOCKET_COUNT + 2);
  uint8_t tcp_body = (uint8_t)(1 + ALLOWED_TCP_COUNT + 2);
  uint8_t v6_body = 4;
  uint8_t total = (uint8_t)(7 + (1 + sol_body) + (1 + tcp_body) + (1 + v6_body) + 1);
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, total));
  /* Check hi32(level) == 0 && hi32(optname) == 0 */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])));
  /* SOL_SOCKET */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOL_SOCKET, 0, sol_body));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
  for (size_t i = 0; i < ALLOWED_SOL_SOCKET_COUNT; i++) {
    uint8_t jt = (uint8_t)(ALLOWED_SOL_SOCKET_COUNT - 1 - i + 1);
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ALLOWED_SOL_SOCKET_OPTS[i], jt, 0));
  }
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  /* IPPROTO_TCP */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)IPPROTO_TCP, 0, tcp_body));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
  for (size_t i = 0; i < ALLOWED_TCP_COUNT; i++) {
    uint8_t jt = (uint8_t)(ALLOWED_TCP_COUNT - 1 - i + 1);
    bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ALLOWED_TCP_OPTS[i], jt, 0));
  }
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  /* IPPROTO_IPV6 */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)IPPROTO_IPV6, 0, v6_body));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)IPV6_V6ONLY, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  /* Unlisted level -> trap */
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
}

/*
 * 64-bit descriptor guard for fd-based metadata/size mutation syscalls (`fchmod`, `ftruncate`):
 * require hi32(fd) == 0 && lo32(fd) >= 3 so inherited stdio descriptors (0, 1, 2) can never be
 * modified even if T2 FS-mutation is granted.
 */
static void bpf_emit_fd_ge_3_guard(size_t *kp, int nr) {
  /* After JEQ nr: LD a0+4 (1) + JEQ 0 (1) + TRAP (1) + LD a0 (1) + JGE 3 (1) + TRAP (1) + ALLOW (1) = 7 */
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 7));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 3u, 1, 0));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/*
 * 64-bit `prlimit64(pid, resource, new_limit, old_limit)` guard:
 * - Require pid == 0 (self only: hi32(args[0]) == 0 && lo32(args[0]) == 0)
 * - Require new_limit == NULL (read-only: hi32(args[2]) == 0 && lo32(args[2]) == 0)
 * Prevents a guest from inspecting or lowering limits of any other process sharing the host UID.
 */
static void bpf_emit_prlimit64_guard(size_t *kp, int nr) {
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 10));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 7));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
  bpf_emit(kp, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  bpf_emit(kp, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
}

static void build_filter(int allow_path_meta, int allow_create, uint32_t self_pid) {
  int plain[MAX_DECLARED];
  int eacces_meta[MAX_DECLARED];
  int m = 0;
  int me = 0;
  int guard_openat = 0;
#ifdef SYS_open
  int guard_open = 0;
#endif
  int guard_mmap = 0;
  int guard_mprotect = 0;
#ifdef SYS_prctl
  int guard_prctl = 0;
#endif
#ifdef SYS_prlimit64
  int guard_prlimit64 = 0;
#endif
#ifdef SYS_tgkill
  int guard_tgkill = 0;
#endif
  int guard_clone = 0;
  int guard_fcntl = 0;
  int guard_ioctl = 0;
  int guard_madvise = 0;
  int guard_fchmod = 0;
  int guard_ftruncate = 0;
#ifdef SYS_socketpair
  int guard_socketpair = 0;
#endif
#ifdef SYS_socket
  int guard_socket = 0;
#endif
#ifdef SYS_listen
  int guard_listen = 0;
#endif
#ifdef SYS_setsockopt
  int guard_setsockopt = 0;
#endif
#ifdef SYS_arch_prctl
  int guard_arch_prctl = 0;
#endif
#ifdef SYS_pkey_mprotect
  int guard_pkey_mprotect = 0;
#endif

  int open_reject_opath = !allow_path_meta ? 1 : 0;
  uint32_t open_write_reject_mask = 0;
  if (!allow_create) {
    open_write_reject_mask |= (uint32_t)(O_CREAT | O_TRUNC | O_APPEND);
    if (!g_is_runtime_profile) {
      open_write_reject_mask |= (uint32_t)(O_WRONLY | O_RDWR);
    }
#ifdef __O_TMPFILE
    /* Mask off O_DIRECTORY so read-only O_DIRECTORY opens (e.g. open(file, O_DIRECTORY)) are not rejected. */
    open_write_reject_mask |= ((uint32_t)__O_TMPFILE & ~(uint32_t)O_DIRECTORY);
#endif
  }
  uint32_t open_reject_mask = (open_reject_opath ? (uint32_t)O_PATH : 0U) | open_write_reject_mask;

  for (int i = 0; i < g_declared_count; i++) {
    int nr = g_declared[i];
#ifdef SYS_clone3
    /* Never allow clone3 to create untraced processes; always handled below as ENOSYS. */
    if (nr == SYS_clone3) continue;
#endif
    if (nr == SYS_clone) {
      guard_clone = 1;
      continue;
    }
    if (!allow_path_meta && is_path_metadata_syscall(nr)) {
      if (g_is_runtime_profile) eacces_meta[me++] = nr;
      continue;
    }
    if (!allow_create && is_fs_create_syscall(nr)) continue;
    if (nr == SYS_mmap) {
      guard_mmap = 1;
      continue;
    }
    if (nr == SYS_mprotect) {
      guard_mprotect = 1;
      continue;
    }
#ifdef SYS_pkey_mprotect
    if (nr == SYS_pkey_mprotect) {
      guard_pkey_mprotect = 1;
      continue;
    }
#endif
#ifdef SYS_prctl
    if (nr == SYS_prctl) {
      guard_prctl = 1;
      continue;
    }
#endif
#ifdef SYS_prlimit64
    if (nr == SYS_prlimit64) {
      guard_prlimit64 = 1;
      continue;
    }
#endif
#ifdef SYS_tgkill
    if (nr == SYS_tgkill) {
      guard_tgkill = 1;
      continue;
    }
#endif
    if (nr == SYS_fcntl) {
      guard_fcntl = 1;
      continue;
    }
    if (nr == SYS_ioctl) {
      guard_ioctl = 1;
      continue;
    }
    if (nr == SYS_madvise) {
      guard_madvise = 1;
      continue;
    }
    if (nr == SYS_fchmod) {
      guard_fchmod = 1;
      continue;
    }
    if (nr == SYS_ftruncate) {
      guard_ftruncate = 1;
      continue;
    }
#ifdef SYS_socketpair
    if (nr == SYS_socketpair) {
      guard_socketpair = 1;
      continue;
    }
#endif
#ifdef SYS_socket
    if (nr == SYS_socket) {
      guard_socket = 1;
      continue;
    }
#endif
#ifdef SYS_listen
    if (nr == SYS_listen) {
      guard_listen = 1;
      continue;
    }
#endif
#ifdef SYS_setsockopt
    if (nr == SYS_setsockopt) {
      guard_setsockopt = 1;
      continue;
    }
#endif
#ifdef SYS_arch_prctl
    if (nr == SYS_arch_prctl) {
      guard_arch_prctl = 1;
      continue;
    }
#endif
    if (open_reject_mask != 0) {
      if (nr == SYS_openat) {
        guard_openat = 1;
        continue;
      }
#ifdef SYS_open
      if (nr == SYS_open) {
        guard_open = 1;
        continue;
      }
#endif
    }
    plain[m++] = nr;
  }

  size_t k = 0;
  /* 1. Verify exact host architecture. */
  bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
  bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, GUEST_AUDIT_ARCH, 1, 0));
  bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));

  /* 2. Plain declared syscalls (segmented to stay strictly within 8-bit BPF_JUMP range). */
  bpf_emit_nr_list(&k, plain, m, SECCOMP_RET_ALLOW);

  /* 3. Landlock-only path metadata EACCES fallback for runtime profiles. */
  if (me > 0) {
    bpf_emit_nr_list(&k, eacces_meta, me, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA));
  }

  /* 4. Mandatory clone3 -> ENOSYS (unconditional). */
#ifdef SYS_clone3
  bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_clone3, 0, 1));
  bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)));
#endif

  /* 5. Mandatory 64-bit argument guards (applied identically to profiles AND custom lists). */
  if (guard_openat) {
    bpf_emit_open_guard(
        &k, SYS_openat, offsetof(struct seccomp_data, args[2]), open_reject_opath, open_write_reject_mask);
  }
#ifdef SYS_open
  if (guard_open) {
    bpf_emit_open_guard(
        &k, SYS_open, offsetof(struct seccomp_data, args[1]), open_reject_opath, open_write_reject_mask);
  }
#endif
  if (guard_mmap) {
    if (g_coverage_mode) {
      /* Under --coverage, forbid both PROT_EXEC and MAP_FIXED / MAP_FIXED_NOREPLACE so a guest
       * can never overwrite an already-mapped executable text page via mmap(). */
      uint32_t bad_flags = (uint32_t)MAP_FIXED;
#ifdef MAP_FIXED_NOREPLACE
      bad_flags |= (uint32_t)MAP_FIXED_NOREPLACE;
#endif
      bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_mmap, 0, 10));
      bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, args[2]) + 4)));
      bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 6));
      bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2])));
      bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 4, 0));
      bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, args[3]) + 4)));
      bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
      bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[3])));
      bpf_emit(&k, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, bad_flags, 0, 1));
      bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
      bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    } else {
      bpf_emit_u64_reject_mask_guard(&k, SYS_mmap, offsetof(struct seccomp_data, args[2]), (uint32_t)PROT_EXEC);
    }
  }
  if (guard_mprotect) {
    uint32_t bad_prot = g_coverage_mode ? (uint32_t)(PROT_WRITE | PROT_EXEC) : (uint32_t)PROT_EXEC;
    bpf_emit_u64_reject_mask_guard(&k, SYS_mprotect, offsetof(struct seccomp_data, args[2]), bad_prot);
  }
#ifdef SYS_pkey_mprotect
  if (guard_pkey_mprotect) {
    uint32_t bad_prot = g_coverage_mode ? (uint32_t)(PROT_WRITE | PROT_EXEC) : (uint32_t)PROT_EXEC;
    bpf_emit_u64_reject_mask_guard(&k, SYS_pkey_mprotect, offsetof(struct seccomp_data, args[2]), bad_prot);
  }
#endif
#ifdef SYS_prctl
  if (guard_prctl) {
    bpf_emit_u64_allowlist_guard(
        &k, SYS_prctl, offsetof(struct seccomp_data, args[0]), ALLOWED_PRCTL_OPTIONS, ALLOWED_PRCTL_COUNT);
  }
#endif
#ifdef SYS_prlimit64
  if (guard_prlimit64) {
    bpf_emit_prlimit64_guard(&k, SYS_prlimit64);
  }
#endif
  if (guard_fcntl) {
    bpf_emit_u64_allowlist_guard(
        &k, SYS_fcntl, offsetof(struct seccomp_data, args[1]), ALLOWED_FCNTL_CMDS, ALLOWED_FCNTL_COUNT);
  }
  if (guard_ioctl) {
    bpf_emit_u64_allowlist_guard(
        &k, SYS_ioctl, offsetof(struct seccomp_data, args[1]), ALLOWED_IOCTL_REQS, ALLOWED_IOCTL_COUNT);
  }
  if (guard_madvise) {
    bpf_emit_u64_allowlist_guard(
        &k, SYS_madvise, offsetof(struct seccomp_data, args[2]), ALLOWED_MADVISE_ADVICES, ALLOWED_MADVISE_COUNT);
  }
  if (guard_fchmod) {
    bpf_emit_fd_ge_3_guard(&k, SYS_fchmod);
  }
  if (guard_ftruncate) {
    bpf_emit_fd_ge_3_guard(&k, SYS_ftruncate);
  }
#ifdef SYS_socketpair
  if (guard_socketpair) {
    bpf_emit_socketpair_guard(&k, SYS_socketpair);
  }
#endif
#ifdef SYS_socket
  if (guard_socket) {
    bpf_emit_socket_guard(&k, SYS_socket);
  }
#endif
#ifdef SYS_listen
  if (guard_listen) {
    bpf_emit_listen_guard(&k, SYS_listen);
  }
#endif
#ifdef SYS_setsockopt
  if (guard_setsockopt) {
    bpf_emit_setsockopt_guard(&k, SYS_setsockopt);
  }
#endif
#ifdef SYS_arch_prctl
  if (guard_arch_prctl) {
    bpf_emit_u64_allowlist_guard(
        &k, SYS_arch_prctl, offsetof(struct seccomp_data, args[0]), ALLOWED_ARCH_PRCTL_CODES, ALLOWED_ARCH_PRCTL_COUNT);
  }
#endif
  if (guard_clone) {
    bpf_emit_clone_guard(&k);
  }
#ifdef SYS_tgkill
  if (guard_tgkill) {
    bpf_emit_tgkill_guard(&k, self_pid, guard_clone);
  }
#endif

  /* 6. Default fail-closed trap. */
  bpf_emit(&k, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
  g_filter_len = (unsigned short)k;
}

#endif /* ZEROLANG_GUEST_SECCOMP_GUARDS_H */
