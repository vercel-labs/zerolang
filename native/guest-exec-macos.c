/*
 * Non-admin macOS (darwin-aarch64) portable Mach-O runner for zerolang.
 *
 * Enforces:
 *  - O_NOFOLLOW regular-file check + Mach-O 64-bit ARM64 LC_CODE_SIGNATURE audit
 *    (requires CS_ADHOC | CS_RUNTIME; rejects CS_GET_TASK_ALLOW, CS_DEBUGGED,
 *     and embedded entitlement blobs in normal mode).
 *  - Process-group isolation, RLIMIT_CPU, kqueue EVFILT_PROC wall-clock timeout,
 *    and proc_pidinfo(PROC_PIDTASKINFO) resident memory cap + peak RSS reporting.
 *  - Concurrent non-blocking stdout/stderr draining up to --max-output bytes.
 *  - Optional Seatbelt confinement via /usr/bin/sandbox-exec with strict
 *    character-allowlisted path interpolation (zero profile injection).
 *  - Normalized single-line JSON output matching Linux guest-exec semantics.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach-o/loader.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CSMAGIC_EMBEDDED_SIGNATURE 0xfade0cc0u
#define CSMAGIC_CODEDIRECTORY 0xfade0c02u
#define CSMAGIC_EMBEDDED_ENTITLEMENTS 0xfade7171u
#define CSMAGIC_EMBEDDED_DER_ENTITLEMENTS 0xfade7172u

#define CS_FLAG_ADHOC 0x00000002u
#define CS_FLAG_GET_TASK_ALLOW 0x00000004u
#define CS_FLAG_RUNTIME 0x00010000u
#define CS_FLAG_DEBUGGED 0x10000000u

#define MAX_MACHO_FILE_BYTES (16u * 1024u * 1024u)
#define MAX_SUPERBLOB_ENTRIES 32u

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000l);
}

static bool pread_exact(int fd, void *buf, size_t len, off_t off) {
  uint8_t *p = (uint8_t *)buf;
  size_t got = 0;
  while (got < len) {
    ssize_t n = pread(fd, p + got, len - got, off + (off_t)got);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    got += (size_t)n;
  }
  return true;
}

static uint32_t read_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static const char *signal_name(int sig) {
  switch (sig) {
    case SIGHUP: return "SIGHUP";
    case SIGINT: return "SIGINT";
    case SIGQUIT: return "SIGQUIT";
    case SIGILL: return "SIGILL";
    case SIGTRAP: return "SIGTRAP";
    case SIGABRT: return "SIGABRT";
    case SIGBUS: return "SIGBUS";
    case SIGFPE: return "SIGFPE";
    case SIGKILL: return "SIGKILL";
    case SIGSEGV: return "SIGSEGV";
    case SIGSYS: return "SIGSYS";
    case SIGPIPE: return "SIGPIPE";
    case SIGALRM: return "SIGALRM";
    case SIGTERM: return "SIGTERM";
    case SIGXCPU: return "SIGXCPU";
    case SIGXFSZ: return "SIGXFSZ";
    default: return "SIGNAL";
  }
}

static void print_json_string(const uint8_t *data, size_t len) {
  putchar('"');
  for (size_t i = 0; i < len; ) {
    uint8_t c = data[i];
    if (c == '"') {
      fputs("\\\"", stdout);
      i++;
    } else if (c == '\\') {
      fputs("\\\\", stdout);
      i++;
    } else if (c == '\b') {
      fputs("\\b", stdout);
      i++;
    } else if (c == '\f') {
      fputs("\\f", stdout);
      i++;
    } else if (c == '\n') {
      fputs("\\n", stdout);
      i++;
    } else if (c == '\r') {
      fputs("\\r", stdout);
      i++;
    } else if (c == '\t') {
      fputs("\\t", stdout);
      i++;
    } else if (c < 0x20 || c == 0x7f) {
      printf("\\u%04x", (unsigned)c);
      i++;
    } else if (c < 0x7f) {
      putchar((int)c);
      i++;
    } else if (c >= 0xc2 && c <= 0xdf && i + 1 < len && (data[i + 1] & 0xc0) == 0x80) {
      /* Valid 2-byte UTF-8 sequence (U+0080..U+07FF): emit verbatim per RFC 8259. */
      fwrite(data + i, 1, 2, stdout);
      i += 2;
    } else if (c >= 0xe0 && c <= 0xef && i + 2 < len &&
               (data[i + 1] & 0xc0) == 0x80 && (data[i + 2] & 0xc0) == 0x80) {
      uint8_t b1 = data[i + 1];
      bool valid = true;
      if (c == 0xe0 && b1 < 0xa0) valid = false;      /* overlong */
      if (c == 0xed && b1 >= 0xa0) valid = false;     /* UTF-16 surrogate */
      if (valid) {
        fwrite(data + i, 1, 3, stdout);
        i += 3;
      } else {
        printf("\\u%04x", (unsigned)c);
        i++;
      }
    } else if (c >= 0xf0 && c <= 0xf4 && i + 3 < len &&
               (data[i + 1] & 0xc0) == 0x80 && (data[i + 2] & 0xc0) == 0x80 &&
               (data[i + 3] & 0xc0) == 0x80) {
      uint8_t b1 = data[i + 1];
      bool valid = true;
      if (c == 0xf0 && b1 < 0x90) valid = false;      /* overlong */
      if (c == 0xf4 && b1 >= 0x90) valid = false;     /* > U+10FFFF */
      if (valid) {
        fwrite(data + i, 1, 4, stdout);
        i += 4;
      } else {
        printf("\\u%04x", (unsigned)c);
        i++;
      }
    } else {
      printf("\\u%04x", (unsigned)c);
      i++;
    }
  }
  putchar('"');
}

static void emit_result_json(
    bool ok,
    const char *outcome,
    bool has_exit,
    int exit_code,
    bool has_sig,
    int sig_num,
    const uint8_t *out_buf,
    size_t out_len,
    bool out_trunc,
    const uint8_t *err_buf,
    size_t err_len,
    bool err_trunc,
    uint64_t elapsed_ms,
    uint64_t peak_rss_bytes,
    const char *sandbox_mode,
    bool rejected_lab_trace,
    const char *error_msg) {
  printf("{\"ok\":%s,\"outcome\":", ok ? "true" : "false");
  print_json_string((const uint8_t *)outcome, strlen(outcome));
  fputs(",\"exit\":", stdout);
  if (has_exit) printf("%d", exit_code);
  else fputs("null", stdout);
  fputs(",\"signal\":", stdout);
  if (has_sig) printf("%d", sig_num);
  else fputs("null", stdout);
  fputs(",\"signalName\":", stdout);
  if (has_sig) {
    const char *sn = signal_name(sig_num);
    print_json_string((const uint8_t *)sn, strlen(sn));
  } else {
    fputs("null", stdout);
  }
  fputs(",\"stdout\":", stdout);
  print_json_string(out_buf ? out_buf : (const uint8_t *)"", out_len);
  fputs(",\"stderr\":", stdout);
  print_json_string(err_buf ? err_buf : (const uint8_t *)"", err_len);
  printf(
      ",\"stdoutTruncated\":%s,\"stderrTruncated\":%s,\"elapsedMs\":%llu,\"peakRssBytes\":%llu,\"sandbox\":",
      out_trunc ? "true" : "false",
      err_trunc ? "true" : "false",
      (unsigned long long)elapsed_ms,
      (unsigned long long)peak_rss_bytes);
  print_json_string((const uint8_t *)sandbox_mode, strlen(sandbox_mode));
  printf(",\"rejectedLabTrace\":%s", rejected_lab_trace ? "true" : "false");
  if (error_msg != NULL) {
    fputs(",\"error\":", stdout);
    print_json_string((const uint8_t *)error_msg, strlen(error_msg));
  }
  fputs("}\n", stdout);
}

static bool is_safe_seatbelt_path(const char *path) {
  if (path == NULL || path[0] != '/') return false;
  size_t len = strlen(path);
  if (len == 0 || len > 1024) return false;
  for (size_t i = 0; i < len; i++) {
    char c = path[i];
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '/' || c == '_' || c == '.' || c == ':' || c == '+' || c == '-';
    if (!ok) return false;
    if (c == '.' && i + 1 < len && path[i + 1] == '.') {
      bool prev_slash = (i == 0 || path[i - 1] == '/');
      bool next_slash = (i + 2 == len || path[i + 2] == '/');
      if (prev_slash && next_slash) return false;
    }
  }
  return true;
}

static bool inspect_macho_fd(
    int fd,
    bool *out_lab_trace,
    char *errbuf,
    size_t errlen) {
  *out_lab_trace = false;
  struct stat st;
  if (fstat(fd, &st) != 0) {
    snprintf(errbuf, errlen, "fstat failed: %s", strerror(errno));
    return false;
  }
  if (!S_ISREG(st.st_mode)) {
    snprintf(errbuf, errlen, "target is not a regular file");
    return false;
  }
  if (st.st_size < (off_t)sizeof(struct mach_header_64) ||
      (uint64_t)st.st_size > (uint64_t)MAX_MACHO_FILE_BYTES) {
    snprintf(errbuf, errlen, "Mach-O size out of bounds");
    return false;
  }
  uint64_t file_size = (uint64_t)st.st_size;

  struct mach_header_64 hdr;
  if (!pread_exact(fd, &hdr, sizeof(hdr), 0)) {
    snprintf(errbuf, errlen, "failed to read mach_header_64");
    return false;
  }
  if (hdr.magic != MH_MAGIC_64) {
    snprintf(errbuf, errlen, "not a 64-bit Mach-O binary");
    return false;
  }
#if defined(__x86_64__)
  if (hdr.cputype != CPU_TYPE_X86_64 || hdr.filetype != MH_EXECUTE) {
    snprintf(errbuf, errlen, "expected x86_64 MH_EXECUTE Mach-O");
    return false;
  }
#else
  if (hdr.cputype != CPU_TYPE_ARM64 || hdr.filetype != MH_EXECUTE) {
    snprintf(errbuf, errlen, "expected ARM64 MH_EXECUTE Mach-O");
    return false;
  }
#endif
  if ((uint64_t)sizeof(hdr) + (uint64_t)hdr.sizeofcmds > file_size) {
    snprintf(errbuf, errlen, "Mach-O load commands exceed file size");
    return false;
  }

  uint64_t cmd_off = sizeof(hdr);
  uint64_t cmd_end = (uint64_t)sizeof(hdr) + (uint64_t)hdr.sizeofcmds;
  bool found_sig = false;
  uint32_t sig_dataoff = 0;
  uint32_t sig_datasize = 0;

  for (uint32_t i = 0; i < hdr.ncmds; i++) {
    if (cmd_off + sizeof(struct load_command) > cmd_end) {
      snprintf(errbuf, errlen, "truncated Mach-O load command");
      return false;
    }
    struct load_command lc;
    if (!pread_exact(fd, &lc, sizeof(lc), (off_t)cmd_off)) {
      snprintf(errbuf, errlen, "failed to read load command");
      return false;
    }
    if (lc.cmdsize < sizeof(struct load_command) || (lc.cmdsize & 3u) != 0 ||
        cmd_off + (uint64_t)lc.cmdsize > cmd_end) {
      snprintf(errbuf, errlen, "invalid load command size");
      return false;
    }
    if (lc.cmd == LC_CODE_SIGNATURE) {
      if (lc.cmdsize < sizeof(struct linkedit_data_command)) {
        snprintf(errbuf, errlen, "truncated LC_CODE_SIGNATURE");
        return false;
      }
      struct linkedit_data_command ldc;
      if (!pread_exact(fd, &ldc, sizeof(ldc), (off_t)cmd_off)) {
        snprintf(errbuf, errlen, "failed to read LC_CODE_SIGNATURE");
        return false;
      }
      found_sig = true;
      sig_dataoff = ldc.dataoff;
      sig_datasize = ldc.datasize;
    }
    cmd_off += lc.cmdsize;
  }

  if (!found_sig || sig_datasize < 12u ||
      (uint64_t)sig_dataoff + (uint64_t)sig_datasize > file_size) {
    snprintf(errbuf, errlen, "missing or truncated LC_CODE_SIGNATURE");
    return false;
  }

  uint8_t sb_hdr[12];
  if (!pread_exact(fd, sb_hdr, sizeof(sb_hdr), (off_t)sig_dataoff)) {
    snprintf(errbuf, errlen, "failed to read SuperBlob header");
    return false;
  }
  uint32_t sb_magic = read_be32(sb_hdr);
  uint32_t sb_len = read_be32(sb_hdr + 4);
  uint32_t sb_count = read_be32(sb_hdr + 8);
  if (sb_magic != CSMAGIC_EMBEDDED_SIGNATURE || sb_len < 12u ||
      sb_len > sig_datasize || sb_count == 0 || sb_count > MAX_SUPERBLOB_ENTRIES) {
    snprintf(errbuf, errlen, "invalid LC_CODE_SIGNATURE SuperBlob");
    return false;
  }
  if ((uint64_t)12u + (uint64_t)sb_count * 8u > (uint64_t)sb_len) {
    snprintf(errbuf, errlen, "SuperBlob index exceeds length");
    return false;
  }

  bool found_cd = false;
  uint32_t cd_flags = 0;
  for (uint32_t i = 0; i < sb_count; i++) {
    uint8_t idx_ent[8];
    if (!pread_exact(fd, idx_ent, 8, (off_t)(sig_dataoff + 12u + i * 8u))) {
      snprintf(errbuf, errlen, "failed to read SuperBlob index entry");
      return false;
    }
    uint32_t blob_off = read_be32(idx_ent + 4);
    if ((uint64_t)blob_off + 16u > (uint64_t)sb_len) {
      snprintf(errbuf, errlen, "SuperBlob entry offset out of bounds");
      return false;
    }
    uint8_t blob_hdr[16];
    if (!pread_exact(fd, blob_hdr, 16, (off_t)(sig_dataoff + blob_off))) {
      snprintf(errbuf, errlen, "failed to read CodeSignature blob header");
      return false;
    }
    uint32_t b_magic = read_be32(blob_hdr);
    if (b_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS || b_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS) {
      *out_lab_trace = true;
      snprintf(errbuf, errlen, "embedded entitlements (lab-trace) rejected in normal mode");
      return false;
    }
    if (b_magic == CSMAGIC_CODEDIRECTORY) {
      found_cd = true;
      cd_flags = read_be32(blob_hdr + 12);
    }
  }

  if (!found_cd) {
    snprintf(errbuf, errlen, "missing CS_CodeDirectory in LC_CODE_SIGNATURE");
    return false;
  }
  if ((cd_flags & (CS_FLAG_GET_TASK_ALLOW | CS_FLAG_DEBUGGED)) != 0u) {
    *out_lab_trace = true;
    snprintf(errbuf, errlen, "lab-trace / CS_GET_TASK_ALLOW signing rejected in normal mode");
    return false;
  }
  if ((cd_flags & (CS_FLAG_ADHOC | CS_FLAG_RUNTIME)) != (CS_FLAG_ADHOC | CS_FLAG_RUNTIME)) {
    snprintf(errbuf, errlen, "CodeDirectory missing required CS_ADHOC | CS_RUNTIME flags");
    return false;
  }
  return true;
}

typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
  bool truncated;
  bool closed;
} PipeCapture;

static void drain_pipe(int fd, PipeCapture *cap) {
  uint8_t tmp[4096];
  for (;;) {
    ssize_t n = read(fd, tmp, sizeof(tmp));
    if (n > 0) {
      size_t u = (size_t)n;
      if (cap->len < cap->cap) {
        size_t take = cap->cap - cap->len;
        if (u < take) take = u;
        memcpy(cap->data + cap->len, tmp, take);
        cap->len += take;
        if (take < u) cap->truncated = true;
      } else {
        cap->truncated = true;
      }
    } else if (n == 0) {
      cap->closed = true;
      break;
    } else {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      cap->closed = true;
      break;
    }
  }
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
  if (s == NULL || s[0] == '\0' || s[0] == '-') return false;
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || end == s || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

int main(int argc, char **argv) {
  const char *macho_arg = NULL;
  const char *cwd_arg = NULL;
  const char *sandbox_dir_arg = NULL;
  bool use_sandbox = false;
  bool sandbox_allow_net = false;
  uint64_t timeout_ms = 5000;
  uint64_t cpu_sec = 5;
  uint64_t max_rss_mb = 128;
  uint64_t max_output = 65536;
  int guest_arg_start = argc;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--") == 0) {
      guest_arg_start = i + 1;
      break;
    } else if (strcmp(a, "--macho") == 0 && i + 1 < argc) {
      macho_arg = argv[++i];
    } else if (strcmp(a, "--cwd") == 0 && i + 1 < argc) {
      cwd_arg = argv[++i];
    } else if (strcmp(a, "--timeout-ms") == 0 && i + 1 < argc) {
      if (!parse_u64_arg(argv[++i], &timeout_ms) || timeout_ms == 0 || timeout_ms > 300000) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, "none", false, "invalid --timeout-ms");
        return 2;
      }
    } else if (strcmp(a, "--cpu-sec") == 0 && i + 1 < argc) {
      if (!parse_u64_arg(argv[++i], &cpu_sec) || cpu_sec == 0 || cpu_sec > 300) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, "none", false, "invalid --cpu-sec");
        return 2;
      }
    } else if (strcmp(a, "--max-rss-mb") == 0 && i + 1 < argc) {
      if (!parse_u64_arg(argv[++i], &max_rss_mb) || max_rss_mb == 0 || max_rss_mb > 4096) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, "none", false, "invalid --max-rss-mb");
        return 2;
      }
    } else if (strcmp(a, "--max-output") == 0 && i + 1 < argc) {
      if (!parse_u64_arg(argv[++i], &max_output) || max_output > 1048576) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, "none", false, "invalid --max-output");
        return 2;
      }
    } else if (strcmp(a, "--sandbox") == 0) {
      use_sandbox = true;
    } else if (strcmp(a, "--sandbox-allow-net") == 0) {
      sandbox_allow_net = true;
    } else if (strcmp(a, "--sandbox-allow-dir") == 0 && i + 1 < argc) {
      sandbox_dir_arg = argv[++i];
    } else {
      emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, "none", false, "unknown or incomplete argument");
      return 2;
    }
  }

  const char *sandbox_mode = use_sandbox ? "seatbelt" : "none";
  if (macho_arg == NULL) {
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "missing --macho <path>");
    return 2;
  }

  /* Open with O_NOFOLLOW first so symlink swaps on the leaf are refused. */
  int bin_fd = open(macho_arg, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (bin_fd < 0) {
    char eb[256];
    snprintf(eb, sizeof(eb), "open(--macho) failed: %s", strerror(errno));
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, eb);
    return 1;
  }

  bool lab_trace = false;
  char errbuf[256];
  if (!inspect_macho_fd(bin_fd, &lab_trace, errbuf, sizeof(errbuf))) {
    close(bin_fd);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, lab_trace, errbuf);
    return 1;
  }

  char resolved_bin[PATH_MAX];
  if (realpath(macho_arg, resolved_bin) == NULL) {
    close(bin_fd);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "realpath(--macho) failed");
    return 1;
  }
  struct stat fd_st, path_st;
  if (fstat(bin_fd, &fd_st) != 0 || lstat(resolved_bin, &path_st) != 0 ||
      fd_st.st_dev != path_st.st_dev || fd_st.st_ino != path_st.st_ino) {
    close(bin_fd);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "target path changed during inspection");
    return 1;
  }
  close(bin_fd);

  char resolved_dir[PATH_MAX];
  resolved_dir[0] = '\0';
  if (sandbox_dir_arg != NULL) {
    if (realpath(sandbox_dir_arg, resolved_dir) == NULL) {
      emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "realpath(--sandbox-allow-dir) failed");
      return 1;
    }
  }

  char sb_profile[4096];
  sb_profile[0] = '\0';
  if (use_sandbox) {
    if (!is_safe_seatbelt_path(resolved_bin)) {
      emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "disallowed characters in resolved binary path for Seatbelt");
      return 1;
    }
    int n = snprintf(
        sb_profile,
        sizeof(sb_profile),
        "(version 1)(deny default)"
        "(allow process-exec (literal \"%s\"))"
        "(allow process-info* (target self))"
        "(allow file-read-data (literal \"/\"))"
        "(allow file-read-data file-map-executable (literal \"%s\"))"
        "(allow file-read-metadata)"
        "(allow file-read-data file-map-executable (subpath \"/usr/lib\"))"
        "(allow file-read-data file-map-executable (subpath \"/System/Library\"))"
        "(allow file-read-data file-map-executable (subpath \"/System/Cryptexes\"))"
        "(allow file-read-data (subpath \"/System/Volumes/Preboot\"))"
        "(allow sysctl-read)",
        resolved_bin,
        resolved_bin);
    if (n < 0 || (size_t)n >= sizeof(sb_profile)) {
      emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "Seatbelt profile overflow");
      return 1;
    }
    size_t pos = (size_t)n;
    if (resolved_dir[0] != '\0') {
      if (!is_safe_seatbelt_path(resolved_dir)) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "disallowed characters in --sandbox-allow-dir for Seatbelt");
        return 1;
      }
      int m = snprintf(
          sb_profile + pos,
          sizeof(sb_profile) - pos,
          "(allow file-read* file-write* (subpath \"%s\"))",
          resolved_dir);
      if (m < 0 || pos + (size_t)m >= sizeof(sb_profile)) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "Seatbelt profile overflow");
        return 1;
      }
      pos += (size_t)m;
    }
    if (sandbox_allow_net) {
      int m = snprintf(
          sb_profile + pos,
          sizeof(sb_profile) - pos,
          "(allow network* (local ip \"localhost:*\"))(allow network* (remote ip \"localhost:*\"))");
      if (m < 0 || pos + (size_t)m >= sizeof(sb_profile)) {
        emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "Seatbelt profile overflow");
        return 1;
      }
    }
  }

  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
    if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
    if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "pipe() failed");
    return 1;
  }

  int kq = kqueue();
  if (kq < 0) {
    close(out_pipe[0]); close(out_pipe[1]);
    close(err_pipe[0]); close(err_pipe[1]);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "kqueue() failed");
    return 1;
  }

  int guest_argc = (guest_arg_start < argc) ? (argc - guest_arg_start) : 0;
  size_t exec_argc = (size_t)guest_argc + (use_sandbox ? 4u : 1u);
  char **exec_argv = (char **)calloc(exec_argc + 1u, sizeof(char *));
  if (exec_argv == NULL) {
    close(kq);
    close(out_pipe[0]); close(out_pipe[1]);
    close(err_pipe[0]); close(err_pipe[1]);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "out of memory");
    return 1;
  }

  size_t ai = 0;
  const char *exec_path = resolved_bin;
  if (use_sandbox) {
    exec_path = "/usr/bin/sandbox-exec";
    exec_argv[ai++] = "/usr/bin/sandbox-exec";
    exec_argv[ai++] = "-p";
    exec_argv[ai++] = sb_profile;
    exec_argv[ai++] = resolved_bin;
  } else {
    exec_argv[ai++] = resolved_bin;
  }
  for (int i = 0; i < guest_argc; i++) {
    exec_argv[ai++] = argv[guest_arg_start + i];
  }
  exec_argv[ai] = NULL;

  uint64_t start_ms = monotonic_ms();
  pid_t pid = fork();
  if (pid < 0) {
    free(exec_argv);
    close(kq);
    close(out_pipe[0]); close(out_pipe[1]);
    close(err_pipe[0]); close(err_pipe[1]);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "fork() failed");
    return 1;
  }

  if (pid == 0) {
    (void)setpgid(0, 0);
    struct rlimit rl;
    rl.rlim_cur = (rlim_t)cpu_sec;
    rl.rlim_max = (rlim_t)cpu_sec;
    (void)setrlimit(RLIMIT_CPU, &rl);
    if (cwd_arg != NULL && chdir(cwd_arg) != 0) {
      _exit(126);
    }
    (void)dup2(out_pipe[1], STDOUT_FILENO);
    (void)dup2(err_pipe[1], STDERR_FILENO);
    close(out_pipe[0]); close(out_pipe[1]);
    close(err_pipe[0]); close(err_pipe[1]);
    close(kq);
    char *empty_env[] = {NULL};
    execve(exec_path, exec_argv, empty_env);
    _exit(127);
  }

  free(exec_argv);
  (void)setpgid(pid, pid);
  close(out_pipe[1]);
  close(err_pipe[1]);

  (void)fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
  (void)fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

  struct kevent evs[3];
  EV_SET(&evs[0], (uintptr_t)out_pipe[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&evs[1], (uintptr_t)err_pipe[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&evs[2], (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
  /* Child may already have exited before EVFILT_PROC registration (ESRCH); handle cleanly below. */
  (void)kevent(kq, evs, 2, NULL, 0, NULL);
  bool child_exited = false;
  if (kevent(kq, &evs[2], 1, NULL, 0, NULL) < 0 && errno == ESRCH) {
    child_exited = true;
  }

  PipeCapture out_cap = {
      .data = (uint8_t *)malloc((size_t)(max_output > 0 ? max_output : 1)),
      .len = 0,
      .cap = (size_t)max_output,
      .truncated = false,
      .closed = false,
  };
  PipeCapture err_cap = {
      .data = (uint8_t *)malloc((size_t)(max_output > 0 ? max_output : 1)),
      .len = 0,
      .cap = (size_t)max_output,
      .truncated = false,
      .closed = false,
  };
  int wait_status = 0;
  if (out_cap.data == NULL || err_cap.data == NULL) {
    free(out_cap.data);
    free(err_cap.data);
    (void)kill(-pid, SIGKILL);
    while (waitpid(pid, &wait_status, 0) < 0 && errno == EINTR) {}
    close(out_pipe[0]);
    close(err_pipe[0]);
    close(kq);
    emit_result_json(false, "exec_error", false, 0, false, 0, NULL, 0, false, NULL, 0, false, 0, 0, sandbox_mode, false, "out of memory");
    return 1;
  }

  uint64_t max_rss_bytes = max_rss_mb * 1024u * 1024u;
  uint64_t peak_rss_bytes = 0;
  bool timed_out = false;
  bool oom_killed = false;
  bool reaped = false;

  while (!child_exited || !out_cap.closed || !err_cap.closed) {
    uint64_t now = monotonic_ms();
    if (now >= start_ms + timeout_ms) {
      if (!child_exited) timed_out = true;
      (void)kill(-pid, SIGKILL);
      break;
    }
    if (!child_exited) {
      struct proc_taskinfo ti;
      int ti_sz = proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti));
      if (ti_sz == (int)sizeof(ti)) {
        if ((uint64_t)ti.pti_resident_size > peak_rss_bytes) {
          peak_rss_bytes = (uint64_t)ti.pti_resident_size;
        }
        if (peak_rss_bytes > max_rss_bytes) {
          oom_killed = true;
          (void)kill(-pid, SIGKILL);
          break;
        }
      }
      pid_t w = waitpid(pid, &wait_status, WNOHANG);
      if (w == pid) {
        reaped = true;
        child_exited = true;
      }
    }

    struct kevent ready[4];
    struct timespec slice = {.tv_sec = 0, .tv_nsec = 25000000L}; /* 25 ms */
    int n = kevent(kq, NULL, 0, ready, 4, &slice);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; i++) {
      if (ready[i].filter == EVFILT_READ) {
        if ((int)ready[i].ident == out_pipe[0]) {
          drain_pipe(out_pipe[0], &out_cap);
          if (out_cap.closed) {
            struct kevent del;
            EV_SET(&del, (uintptr_t)out_pipe[0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
            (void)kevent(kq, &del, 1, NULL, 0, NULL);
          }
        } else if ((int)ready[i].ident == err_pipe[0]) {
          drain_pipe(err_pipe[0], &err_cap);
          if (err_cap.closed) {
            struct kevent del;
            EV_SET(&del, (uintptr_t)err_pipe[0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
            (void)kevent(kq, &del, 1, NULL, 0, NULL);
          }
        }
      } else if (ready[i].filter == EVFILT_PROC) {
        child_exited = true;
      }
    }
    if (child_exited) {
      drain_pipe(out_pipe[0], &out_cap);
      drain_pipe(err_pipe[0], &err_cap);
      if (out_cap.closed && err_cap.closed) break;
    }
  }

  if (!reaped) {
    while (waitpid(pid, &wait_status, 0) < 0 && errno == EINTR) {}
  }
  drain_pipe(out_pipe[0], &out_cap);
  drain_pipe(err_pipe[0], &err_cap);

  /* Also sample wait4/rusage if taskinfo wasn't caught on fast-exiting binaries. */
  struct rusage ru;
  if (getrusage(RUSAGE_CHILDREN, &ru) == 0 && (uint64_t)ru.ru_maxrss > peak_rss_bytes) {
    peak_rss_bytes = (uint64_t)ru.ru_maxrss;
  }

  uint64_t elapsed_ms = monotonic_ms() - start_ms;
  close(out_pipe[0]);
  close(err_pipe[0]);
  close(kq);

  if (timed_out) {
    emit_result_json(true, "timeout", false, 0, true, SIGKILL, out_cap.data, out_cap.len, out_cap.truncated, err_cap.data, err_cap.len, err_cap.truncated, elapsed_ms, peak_rss_bytes, sandbox_mode, false, NULL);
  } else if (oom_killed) {
    emit_result_json(true, "oom", false, 0, true, SIGKILL, out_cap.data, out_cap.len, out_cap.truncated, err_cap.data, err_cap.len, err_cap.truncated, elapsed_ms, peak_rss_bytes, sandbox_mode, false, NULL);
  } else if (WIFEXITED(wait_status)) {
    emit_result_json(true, "exited", true, WEXITSTATUS(wait_status), false, 0, out_cap.data, out_cap.len, out_cap.truncated, err_cap.data, err_cap.len, err_cap.truncated, elapsed_ms, peak_rss_bytes, sandbox_mode, false, NULL);
  } else if (WIFSIGNALED(wait_status)) {
    emit_result_json(true, "signal", false, 0, true, WTERMSIG(wait_status), out_cap.data, out_cap.len, out_cap.truncated, err_cap.data, err_cap.len, err_cap.truncated, elapsed_ms, peak_rss_bytes, sandbox_mode, false, NULL);
  } else {
    emit_result_json(false, "exec_error", false, 0, false, 0, out_cap.data, out_cap.len, out_cap.truncated, err_cap.data, err_cap.len, err_cap.truncated, elapsed_ms, peak_rss_bytes, sandbox_mode, false, "unexpected wait status");
  }

  free(out_cap.data);
  free(err_cap.data);
  return 0;
}
