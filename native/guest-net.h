/*
 * Audited Linux loopback networking & isolated TCP relay child for guest-exec (`--net`).
 *
 * Security boundaries:
 * - Requires unprivileged CLONE_NEWNET (never runs with --allow-no-namespaces).
 * - Host listener socket is bound on 127.0.0.1:<host_port> BEFORE unshare(CLONE_NEWNET).
 * - Dedicated relay child runs in the guest netns, isolated from the ptrace supervisor and
 *   from the guest, confined by PR_SET_NO_NEW_PRIVS + Landlock deny-all + minimal seccomp.
 * - Real readiness probes pre-opened /proc/self/net/tcp{,6} for TCP_LISTEN (0A) on
 *   <guest_port> without issuing spurious TCP connections to the guest's accept loop.
 */
#ifndef ZEROLANG_GUEST_NET_H
#define ZEROLANG_GUEST_NET_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "guest-landlock.h"

enum {
  GUEST_NET_NONE = 0,
  GUEST_NET_LOOPBACK = 1,
  GUEST_NET_LOOPBACK_PORT = 2,
};

typedef struct {
  int mode;
  uint16_t guest_port;
  uint16_t host_port;
} guest_net_cfg;

#define RELAY_MAX_CONNS 16
#define RELAY_BUF_SIZE 16384
#define GUEST_NET_MAX_LISTEN_BACKLOG 4
#define GUEST_NET_DEFAULT_FDS 16
#define GUEST_NET_MAX_FDS 32
#define GUEST_NET_MAX_SOCK_BUF 8192
#define GUEST_NET_MAX_TW_BUCKETS 16
#define GUEST_NET_MIN_USER_RSS_BYTES (4ULL * 1024ULL * 1024ULL)

/*
 * Conservative worst-case kernel socket-buffer memory (bytes) when no memory cgroup is attached
 * to account kernel socket kmem directly under `memory.max`:
 * - Up to `max_sockets = max_fds - 3` live socket descriptors; each may be a TCP listener holding
 *   up to `GUEST_NET_MAX_LISTEN_BACKLOG + 1` pending unaccepted server sockets PLUS up to
 *   `GUEST_NET_MAX_LISTEN_BACKLOG + 1` paired closed client-side closing/orphan sockets
 *   (`FIN_WAIT1`/`FIN_WAIT2`) that retain kernel send/receive buffers after `close(fd)`
 *   (`1 + 2 * (backlog + 1)` kernel sockets per live FD).
 * - When the `loopback-port` relay is active, up to `RELAY_MAX_CONNS` relay-owned kernel TCP
 *   sockets PLUS up to `RELAY_MAX_CONNS` paired closed guest-side orphan sockets live in the
 *   guest netns.
 * - Up to `GUEST_NET_MAX_TW_BUCKETS` closed `TIME_WAIT` sockets (hard-capped via per-netns
 *   `tcp_max_tw_buckets`), conservatively budgeted at full socket size.
 * - Each kernel TCP socket may hold up to `2 * (tcp_rmem_max + tcp_wmem_max)` accounting for
 *   Linux `sk_buff` overhead doubling (32 KiB per socket at 8 KiB tcp_rmem/tcp_wmem).
 */
static inline uint64_t guest_net_worst_case_socket_bytes_ex(uint64_t max_fds, int has_relay) {
  uint64_t max_sockets = max_fds > 3 ? (max_fds - 3) : 0;
  uint64_t per_fd_sockets = 1ULL + 2ULL * (uint64_t)(GUEST_NET_MAX_LISTEN_BACKLOG + 1);
  uint64_t total_kernel_sockets = max_sockets * per_fd_sockets + (uint64_t)GUEST_NET_MAX_TW_BUCKETS;
  if (has_relay) {
    total_kernel_sockets += 2ULL * (uint64_t)RELAY_MAX_CONNS;
  }
  uint64_t per_socket_bytes = 2ULL * (uint64_t)(GUEST_NET_MAX_SOCK_BUF + GUEST_NET_MAX_SOCK_BUF);
  return total_kernel_sockets * per_socket_bytes;
}

static inline uint64_t guest_net_worst_case_socket_bytes(uint64_t max_fds) {
  return guest_net_worst_case_socket_bytes_ex(max_fds, 0);
}

static int guest_net_parse_port(const char *s, size_t len, int allow_zero, uint16_t *out) {
  if (len == 0 || len > 5) return -1;
  uint32_t v = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return -1;
    v = v * 10u + (uint32_t)(s[i] - '0');
  }
  if (v > 65535u) return -1;
  if (!allow_zero && v == 0u) return -1;
  *out = (uint16_t)v;
  return 0;
}

static int guest_net_parse_arg(const char *arg, guest_net_cfg *out) {
  memset(out, 0, sizeof *out);
  if (strcmp(arg, "none") == 0) {
    out->mode = GUEST_NET_NONE;
    return 0;
  }
  if (strcmp(arg, "loopback") == 0) {
    out->mode = GUEST_NET_LOOPBACK;
    return 0;
  }
  const char *prefix = "loopback-port=";
  size_t plen = strlen(prefix);
  if (strncmp(arg, prefix, plen) == 0) {
    const char *spec = arg + plen;
    const char *colon = strchr(spec, ':');
    uint16_t gport = 0;
    uint16_t hport = 0;
    if (colon == NULL) {
      if (guest_net_parse_port(spec, strlen(spec), 0, &gport) != 0) return -1;
      hport = 0;
    } else {
      if (guest_net_parse_port(spec, (size_t)(colon - spec), 0, &gport) != 0) return -1;
      if (guest_net_parse_port(colon + 1, strlen(colon + 1), 1, &hport) != 0) return -1;
    }
    out->mode = GUEST_NET_LOOPBACK_PORT;
    out->guest_port = gport;
    out->host_port = hport;
    return 0;
  }
  return -1;
}

static int guest_net_bind_host_listener(uint16_t host_port, int *fd_out, uint16_t *bound_port_out) {
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  int one = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(host_port);
  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
    close(fd);
    return -1;
  }
  if (listen(fd, RELAY_MAX_CONNS) != 0) {
    close(fd);
    return -1;
  }
  socklen_t alen = sizeof addr;
  if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
    close(fd);
    return -1;
  }
  *fd_out = fd;
  *bound_port_out = ntohs(addr.sin_port);
  return 0;
}

static int guest_net_write_sysctl(const char *path, const char *val) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t len = strlen(val);
  ssize_t n = write(fd, val, len);
  int saved = errno;
  close(fd);
  errno = saved;
  return (n == (ssize_t)len) ? 0 : -1;
}

/*
 * Enforce hard per-netns kernel socket memory & queue bounds inside the guest's isolated
 * CLONE_NEWNET namespace so pending unaccepted connections, closed TIME_WAIT/orphan sockets,
 * and TCP send/receive buffers cannot push host kernel memory past budget even when no memory
 * cgroup is delegated:
 * - somaxconn = 4 (kernel-clamps every listen(fd, backlog) accept queue to <= 4)
 * - tcp_max_syn_backlog = 4 (caps half-open SYN queue)
 * - tcp_abort_on_overflow = 1 (immediately RST excess pending connections instead of queuing)
 * - tcp_rmem / tcp_wmem max = 8192 B (8 KiB cap per IPv4/IPv6 TCP socket buffer)
 * - tcp_max_tw_buckets = 16 (caps closed TIME_WAIT sockets across IPv4 and IPv6)
 * - tcp_fin_timeout = 1 s & tcp_orphan_retries = 1 (fast orphan/FIN_WAIT2 reclaim)
 * Fails closed if any mandatory backlog, TIME_WAIT, or buffer sysctl cannot be written.
 */
static int guest_net_apply_netns_limits(void) {
  if (guest_net_write_sysctl("/proc/sys/net/core/somaxconn", "4\n") != 0) return -1;
  if (guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_max_syn_backlog", "4\n") != 0) return -1;
  if (guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_rmem", "4096 4096 8192\n") != 0) return -1;
  if (guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_wmem", "4096 4096 8192\n") != 0) return -1;
  if (guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_max_tw_buckets", "16\n") != 0) return -1;
  if (guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_fin_timeout", "1\n") != 0) return -1;
  (void)guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_abort_on_overflow", "1\n");
  (void)guest_net_write_sysctl("/proc/sys/net/ipv4/tcp_orphan_retries", "1\n");
  return 0;
}

static int guest_net_bring_up_lo(void) {
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  memcpy(ifr.ifr_name, "lo", 3);
  if (ioctl(fd, SIOCGIFFLAGS, &ifr) != 0) {
    close(fd);
    return -1;
  }
  ifr.ifr_flags |= (short)(IFF_UP | IFF_RUNNING);
  int rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
  close(fd);
  return rc == 0 ? 0 : -1;
}

static void guest_net_write_all_best_effort(int fd, const char *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      break;
    }
    off += (size_t)n;
  }
}

/* Parse /proc/self/net/tcp{,6} lines for a local socket in state 0A (TCP_LISTEN) on `guest_port`. */
static int guest_net_proc_has_listener(int proc_fd, uint16_t guest_port) {
  if (proc_fd < 0) return 0;
  if (lseek(proc_fd, 0, SEEK_SET) != 0) return 0;
  char buf[32768];
  size_t total = 0;
  for (;;) {
    if (total + 1 >= sizeof buf) break;
    ssize_t n = read(proc_fd, buf + total, sizeof buf - 1 - total);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      break;
    }
    total += (size_t)n;
  }
  buf[total] = '\0';
  char needle[8];
  snprintf(needle, sizeof needle, ":%04X ", (unsigned)guest_port);
  const char *p = buf;
  while (*p != '\0') {
    const char *nl = strchr(p, '\n');
    size_t line_len = nl != NULL ? (size_t)(nl - p) : strlen(p);
    /* Line format: "  sl: local_addr:PORT rem_addr:PORT ST ..." */
    const char *colon = memchr(p, ':', line_len);
    if (colon != NULL) {
      const char *rest = colon + 1;
      size_t rest_len = line_len - (size_t)(rest - p);
      /* Skip leading whitespace to local_address */
      while (rest_len > 0 && (*rest == ' ' || *rest == '\t')) {
        rest++;
        rest_len--;
      }
      const char *lcolon = memchr(rest, ':', rest_len);
      if (lcolon != NULL && (size_t)(rest + rest_len - lcolon) >= 6 &&
          memcmp(lcolon, needle, 6) == 0) {
        const char *after_lport = lcolon + 6;
        size_t rem_len = (size_t)(rest + rest_len - after_lport);
        const char *sp = memchr(after_lport, ' ', rem_len);
        if (sp != NULL && (size_t)(after_lport + rem_len - sp) >= 3 &&
            sp[1] == '0' && sp[2] == 'A' && (sp[3] == ' ' || sp[3] == '\t' || sp[3] == '\0' || sp[3] == '\n')) {
          return 1;
        }
      }
    }
    if (nl == NULL) break;
    p = nl + 1;
  }
  return 0;
}

static int guest_net_install_relay_seccomp(void) {
  /* Minimal seccomp filter for the isolated TCP relay child:
   * - Arch check
   * - Guarded `socket(AF_INET, SOCK_STREAM[|SOCK_NONBLOCK|SOCK_CLOEXEC], 0)`
   * - Plain allowlist: accept4, connect, read, write, lseek, poll/ppoll, shutdown, close,
   *   exit_group, rt_sigreturn. Everything else -> SECCOMP_RET_TRAP. */
  struct sock_filter f[64];
  size_t k = 0;
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, GUEST_AUDIT_ARCH, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

  /* socket guard: body = 21 instructions after JEQ SYS_socket (allows AF_INET or AF_INET6 loopback) */
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_socket, 0, 21);
  /* args[0] in { AF_INET, AF_INET6 } (hi == 0) */
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4);
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET, 2, 0);
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET6, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  /* args[1] == SOCK_STREAM | optional NONBLOCK/CLOEXEC (hi == 0) */
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4);
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
  f[k++] = (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~(uint32_t)(SOCK_NONBLOCK | SOCK_CLOEXEC));
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  /* args[2] == 0 (hi == 0, lo == 0) */
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4);
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
  f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

  const int allow_nrs[] = {
      SYS_accept4,
      SYS_connect,
      SYS_read,
      SYS_write,
      SYS_lseek,
#ifdef SYS_poll
      SYS_poll,
#endif
#ifdef SYS_ppoll
      SYS_ppoll,
#endif
      SYS_shutdown,
      SYS_close,
      SYS_exit_group,
      SYS_rt_sigreturn,
  };
  size_t count = sizeof(allow_nrs) / sizeof(allow_nrs[0]);
  for (size_t i = 0; i < count; i++) {
    uint8_t jt = (uint8_t)(count - 1 - i + 1);
    f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)allow_nrs[i], jt, 0);
  }
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

  struct sock_fprog prog = {(unsigned short)k, f};
  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

typedef struct {
  int host_fd;
  int guest_fd;
  int host_eof;
  int guest_eof;
  size_t h2g_head, h2g_len;
  size_t g2h_head, g2h_len;
  uint8_t h2g[RELAY_BUF_SIZE];
  uint8_t g2h[RELAY_BUF_SIZE];
} relay_conn;

static void relay_conn_close(relay_conn *c) {
  if (c->host_fd >= 0) close(c->host_fd);
  if (c->guest_fd >= 0) close(c->guest_fd);
  c->host_fd = -1;
  c->guest_fd = -1;
}

static void guest_net_relay_main(
    int host_listen_fd,
    uint16_t bound_host_port,
    uint16_t guest_port,
    int ctl_read_fd,
    int ready_ack_write_fd,
    int ready_fd,
    uint64_t ready_timeout_ms) {
  /* Open /proc/self/net/tcp{,6} BEFORE Landlock deny-all + seccomp so readiness polling needs ZERO open() syscalls. */
  int proc_tcp_fd = open("/proc/self/net/tcp", O_RDONLY | O_CLOEXEC);
  int proc_tcp6_fd = open("/proc/self/net/tcp6", O_RDONLY | O_CLOEXEC);

  /* Close all extraneous fds (including stdin/stdout/stderr so relay never touches supervisor stdout). */
  int max_fd = (int)sysconf(_SC_OPEN_MAX);
  if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
  for (int fd = 0; fd < max_fd; fd++) {
    if (fd == host_listen_fd || fd == ctl_read_fd || fd == ready_ack_write_fd ||
        fd == ready_fd || fd == proc_tcp_fd || fd == proc_tcp6_fd) {
      continue;
    }
    close(fd);
  }
  signal(SIGPIPE, SIG_IGN);
  prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(120);
  if (guest_landlock_deny_all() != 0) _exit(120);
  if (guest_net_install_relay_seccomp() != 0) _exit(120);

  /* Phase 1: Wait until the guest actually enters TCP_LISTEN (0A) on `guest_port` inside the guest netns. */
  uint64_t waited_ms = 0;
  int listening = 0;
  int listen_v6 = 0;
  for (;;) {
    if (guest_net_proc_has_listener(proc_tcp_fd, guest_port)) {
      listening = 1;
      listen_v6 = 0;
      break;
    }
    if (guest_net_proc_has_listener(proc_tcp6_fd, guest_port)) {
      listening = 1;
      listen_v6 = 1;
      break;
    }
    if (waited_ms >= ready_timeout_ms) break;
    struct pollfd cp = {ctl_read_fd, POLLIN | POLLHUP, 0};
    int pr = poll(&cp, 1, 5);
    if (pr > 0 && (cp.revents & (POLLHUP | POLLERR | POLLIN))) {
      _exit(0);
    }
    waited_ms += 5;
  }
  if (proc_tcp_fd >= 0) close(proc_tcp_fd);
  if (proc_tcp6_fd >= 0) close(proc_tcp6_fd);

  if (!listening) {
    char t = 'T';
    guest_net_write_all_best_effort(ready_ack_write_fd, &t, 1);
    close(ready_ack_write_fd);
    if (ready_fd >= 0) {
      const char *msg = "{\"event\":\"failed\",\"outcome\":\"ready-timeout\",\"error\":\"guest did not listen on port\"}\n";
      guest_net_write_all_best_effort(ready_fd, msg, strlen(msg));
      close(ready_fd);
    }
    _exit(0);
  }

  {
    char r = 'R';
    guest_net_write_all_best_effort(ready_ack_write_fd, &r, 1);
    close(ready_ack_write_fd);
    if (ready_fd >= 0) {
      char msg[160];
      int n = snprintf(msg, sizeof msg,
                       "{\"event\":\"ready\",\"hostPort\":%u,\"guestPort\":%u,\"guestListening\":true}\n",
                       (unsigned)bound_host_port, (unsigned)guest_port);
      if (n > 0) guest_net_write_all_best_effort(ready_fd, msg, (size_t)n);
      close(ready_fd);
    }
  }

  /* Phase 2: Bounded non-blocking TCP relay between host_listen_fd (host netns) and guest loopback
   * (`127.0.0.1:guest_port` for IPv4 listeners, `[::1]:guest_port` for IPv6-only listeners). */
  static relay_conn conns[RELAY_MAX_CONNS];
  for (int i = 0; i < RELAY_MAX_CONNS; i++) {
    conns[i].host_fd = -1;
    conns[i].guest_fd = -1;
  }
  struct sockaddr_in guest_addr4;
  memset(&guest_addr4, 0, sizeof guest_addr4);
  guest_addr4.sin_family = AF_INET;
  guest_addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  guest_addr4.sin_port = htons(guest_port);

  struct sockaddr_in6 guest_addr6;
  memset(&guest_addr6, 0, sizeof guest_addr6);
  guest_addr6.sin6_family = AF_INET6;
  guest_addr6.sin6_addr = in6addr_loopback;
  guest_addr6.sin6_port = htons(guest_port);

  int draining = 0;
  int drain_ticks = 0;
  for (;;) {
    struct pollfd pfds[2 + 2 * RELAY_MAX_CONNS];
    int map_idx[2 + 2 * RELAY_MAX_CONNS];
    int map_side[2 + 2 * RELAY_MAX_CONNS]; /* 0 = host, 1 = guest */
    nfds_t nfds = 0;

    int ctl_slot = -1;
    if (!draining) {
      ctl_slot = (int)nfds;
      pfds[nfds].fd = ctl_read_fd;
      pfds[nfds].events = POLLIN | POLLHUP;
      pfds[nfds].revents = 0;
      nfds++;
    }

    int active = 0;
    for (int i = 0; i < RELAY_MAX_CONNS; i++) {
      if (conns[i].host_fd >= 0) active++;
    }
    if (draining && active == 0) break;

    int listen_slot = -1;
    if (!draining && active < RELAY_MAX_CONNS) {
      listen_slot = (int)nfds;
      pfds[nfds].fd = host_listen_fd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      nfds++;
    }

    for (int i = 0; i < RELAY_MAX_CONNS; i++) {
      relay_conn *c = &conns[i];
      if (c->host_fd < 0 || c->guest_fd < 0) continue;
      short hev = 0;
      if (!draining && !c->host_eof && c->h2g_len < RELAY_BUF_SIZE) hev |= POLLIN;
      if (c->g2h_len > 0) hev |= POLLOUT;
      if (hev != 0) {
        map_idx[nfds] = i;
        map_side[nfds] = 0;
        pfds[nfds].fd = c->host_fd;
        pfds[nfds].events = hev;
        pfds[nfds].revents = 0;
        nfds++;
      }
      short gev = 0;
      if (!c->guest_eof && c->g2h_len < RELAY_BUF_SIZE) gev |= POLLIN;
      if (c->h2g_len > 0) gev |= POLLOUT;
      if (gev != 0) {
        map_idx[nfds] = i;
        map_side[nfds] = 1;
        pfds[nfds].fd = c->guest_fd;
        pfds[nfds].events = gev;
        pfds[nfds].revents = 0;
        nfds++;
      }
    }

    if (draining && nfds == 0) break;
    int pr = poll(pfds, nfds, draining ? 10 : 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (draining && pr == 0) {
      if (++drain_ticks >= 20) break;
      continue;
    }
    if (ctl_slot >= 0 && (pfds[ctl_slot].revents & (POLLHUP | POLLERR | POLLIN))) {
      draining = 1;
      close(host_listen_fd);
      host_listen_fd = -1;
      continue;
    }

    if (listen_slot >= 0 && (pfds[listen_slot].revents & POLLIN)) {
      for (;;) {
        int slot = -1;
        for (int i = 0; i < RELAY_MAX_CONNS; i++) {
          if (conns[i].host_fd < 0) {
            slot = i;
            break;
          }
        }
        if (slot < 0) break;
        int hfd = accept4(host_listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (hfd < 0) break;
        int gfd = socket(listen_v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (gfd < 0) {
          close(hfd);
          continue;
        }
        int cr = listen_v6
                     ? connect(gfd, (struct sockaddr *)&guest_addr6, sizeof guest_addr6)
                     : connect(gfd, (struct sockaddr *)&guest_addr4, sizeof guest_addr4);
        if (cr != 0 && errno != EINPROGRESS) {
          close(gfd);
          close(hfd);
          continue;
        }
        relay_conn *c = &conns[slot];
        memset(c, 0, sizeof *c);
        c->host_fd = hfd;
        c->guest_fd = gfd;
      }
    }

    nfds_t start = (nfds_t)((ctl_slot >= 0 ? 1 : 0) + (listen_slot >= 0 ? 1 : 0));
    for (nfds_t p = start; p < nfds; p++) {
      if (pfds[p].revents == 0) continue;
      relay_conn *c = &conns[map_idx[p]];
      if (c->host_fd < 0 || c->guest_fd < 0) continue;
      int side = map_side[p];
      if (pfds[p].revents & POLLERR) {
        relay_conn_close(c);
        continue;
      }
      if (side == 0) {
        if ((pfds[p].revents & (POLLIN | POLLHUP)) && !c->host_eof && c->h2g_len < RELAY_BUF_SIZE) {
          size_t tail = (c->h2g_head + c->h2g_len) % RELAY_BUF_SIZE;
          size_t space = RELAY_BUF_SIZE - c->h2g_len;
          size_t chunk = RELAY_BUF_SIZE - tail;
          if (chunk > space) chunk = space;
          ssize_t n = read(c->host_fd, c->h2g + tail, chunk);
          if (n > 0) {
            c->h2g_len += (size_t)n;
          } else if (n == 0) {
            c->host_eof = 1;
            if (c->h2g_len == 0) (void)shutdown(c->guest_fd, SHUT_WR);
          } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            relay_conn_close(c);
            continue;
          }
        }
        if ((pfds[p].revents & POLLOUT) && c->g2h_len > 0) {
          size_t chunk = RELAY_BUF_SIZE - c->g2h_head;
          if (chunk > c->g2h_len) chunk = c->g2h_len;
          ssize_t n = write(c->host_fd, c->g2h + c->g2h_head, chunk);
          if (n > 0) {
            c->g2h_head = (c->g2h_head + (size_t)n) % RELAY_BUF_SIZE;
            c->g2h_len -= (size_t)n;
            if (c->g2h_len == 0 && c->guest_eof) (void)shutdown(c->host_fd, SHUT_WR);
          } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            relay_conn_close(c);
            continue;
          }
        }
      } else {
        if ((pfds[p].revents & (POLLIN | POLLHUP)) && !c->guest_eof && c->g2h_len < RELAY_BUF_SIZE) {
          size_t tail = (c->g2h_head + c->g2h_len) % RELAY_BUF_SIZE;
          size_t space = RELAY_BUF_SIZE - c->g2h_len;
          size_t chunk = RELAY_BUF_SIZE - tail;
          if (chunk > space) chunk = space;
          ssize_t n = read(c->guest_fd, c->g2h + tail, chunk);
          if (n > 0) {
            c->g2h_len += (size_t)n;
          } else if (n == 0) {
            c->guest_eof = 1;
            if (c->g2h_len == 0) (void)shutdown(c->host_fd, SHUT_WR);
          } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            relay_conn_close(c);
            continue;
          }
        }
        if ((pfds[p].revents & POLLOUT) && c->h2g_len > 0) {
          size_t chunk = RELAY_BUF_SIZE - c->h2g_head;
          if (chunk > c->h2g_len) chunk = c->h2g_len;
          ssize_t n = write(c->guest_fd, c->h2g + c->h2g_head, chunk);
          if (n > 0) {
            c->h2g_head = (c->h2g_head + (size_t)n) % RELAY_BUF_SIZE;
            c->h2g_len -= (size_t)n;
            if (c->h2g_len == 0 && c->host_eof) (void)shutdown(c->guest_fd, SHUT_WR);
          } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            relay_conn_close(c);
            continue;
          }
        }
      }
      if ((c->host_eof || draining) && c->guest_eof && c->h2g_len == 0 && c->g2h_len == 0) {
        relay_conn_close(c);
      }
    }
  }

  for (int i = 0; i < RELAY_MAX_CONNS; i++) relay_conn_close(&conns[i]);
  _exit(0);
}

static int guest_net_spawn_relay(
    int host_listen_fd,
    uint16_t bound_host_port,
    uint16_t guest_port,
    int ready_fd,
    uint64_t ready_timeout_ms,
    int *ctl_write_out,
    int *ready_ack_read_out,
    pid_t *relay_pid_out) {
  int ctl[2] = {-1, -1};
  int ack[2] = {-1, -1};
  if (pipe2(ctl, O_CLOEXEC) != 0) return -1;
  if (pipe2(ack, O_CLOEXEC | O_NONBLOCK) != 0) {
    close(ctl[0]);
    close(ctl[1]);
    return -1;
  }
  pid_t pid = fork();
  if (pid < 0) {
    close(ctl[0]);
    close(ctl[1]);
    close(ack[0]);
    close(ack[1]);
    return -1;
  }
  if (pid == 0) {
    close(ctl[1]);
    close(ack[0]);
    guest_net_relay_main(host_listen_fd, bound_host_port, guest_port, ctl[0], ack[1], ready_fd, ready_timeout_ms);
    _exit(125);
  }
  close(ctl[0]);
  close(ack[1]);
  *ctl_write_out = ctl[1];
  *ready_ack_read_out = ack[0];
  *relay_pid_out = pid;
  return 0;
}

static void guest_net_stop_relay(
    pid_t *relay_pid,
    int *ctl_write_fd,
    int *ready_ack_read_fd,
    int ready_fd,
    const char *fail_outcome,
    const char *fail_error) {
  int already_reported = 0;
  if (*ready_ack_read_fd >= 0) {
    char b = 0;
    if (read(*ready_ack_read_fd, &b, 1) == 1 && (b == 'R' || b == 'T')) {
      already_reported = 1;
    }
    close(*ready_ack_read_fd);
    *ready_ack_read_fd = -1;
  }
  if (*ctl_write_fd >= 0) {
    close(*ctl_write_fd);
    *ctl_write_fd = -1;
  }
  if (*relay_pid > 0) {
    /* Give the isolated relay child up to 250 ms to flush pending guest->host response bytes
     * before forcing termination with SIGKILL. */
    int reaped = 0;
    int ws = 0;
    for (int i = 0; i < 50; i++) {
      pid_t r = waitpid(*relay_pid, &ws, WNOHANG);
      if (r == *relay_pid || (r < 0 && errno == ECHILD)) {
        reaped = 1;
        break;
      }
      struct pollfd dummy = {-1, 0, 0};
      (void)poll(&dummy, 0, 5);
    }
    if (!reaped) {
      kill(*relay_pid, SIGKILL);
      while (waitpid(*relay_pid, &ws, 0) < 0 && errno == EINTR) {}
    }
    *relay_pid = -1;
  }
  if (!already_reported && ready_fd >= 0) {
    char msg[256];
    int n = snprintf(msg, sizeof msg,
                     "{\"event\":\"failed\",\"outcome\":\"%s\",\"error\":\"%s\"}\n",
                     fail_outcome != NULL ? fail_outcome : "exited",
                     fail_error != NULL ? fail_error : "guest stopped before listening");
    if (n > 0) guest_net_write_all_best_effort(ready_fd, msg, (size_t)n);
  }
}

#endif /* ZEROLANG_GUEST_NET_H */
