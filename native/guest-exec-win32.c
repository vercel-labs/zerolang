/*
 * Non-admin Windows x64 (`win32-x86_64`) portable PE32+ runner for zerolang.
 *
 * Enforces resource and code-integrity controls strictly without admin/UAC privileges:
 *  - Win32 Job Object (`KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS = 1`, memory cap, CPU time cap,
 *    basic UI restrictions)
 *  - Arbitrary Code Guard (ACG: `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`), DEP/NX, and
 *    `FORCE_RELOCATE_IMAGES_ALWAYS_ON` via `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`
 *  - Optional `DEBUG_ONLY_THIS_PROCESS` debug loop distinguishing startup loader breakpoint,
 *    guest traps (`BREAKPOINT`/`SINGLE_STEP`), fatal faults (`ACCESS_VIOLATION`, etc.),
 *    non-fatal internal DLL exceptions, wall-clock timeout, and normal exit
 *  - Optional `--unwind-probe` calling Windows's native `RtlVirtualUnwind` over the live
 *    suspended guest thread across shim -> core -> `_start` frames
 *
 * Note (Plan v3 AR6): Job Object + ACG are resource and code-integrity controls, NOT OS I/O
 * sandboxing. Static whole-program write-safety (`verifyCore` + `verifyWriteSafety`) + PE32+
 * re-derivation (`verifyWin32X64PeRederivation`) + trap-stamped `allowed_host_slots` are the
 * documented v1 boundary.
 *
 * Builds cleanly with zero warnings under both MSVC (`cl /O2 /W4 /WX`) and MinGW
 * (`x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror`).
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE
#define PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE 0x00000001ULL
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE
#define PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE 0x00000002ULL
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON (0x1ULL << 8)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON (0x1ULL << 36)
#endif
#ifndef PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY
#define PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY 0x00020007
#endif

typedef struct {
  HANDLE pipe;
  uint8_t *data;
  size_t len;
  size_t cap;
  bool truncated;
} PipeReader;

typedef struct {
  HANDLE src;
  HANDLE dst;
} PipeStream;

typedef struct {
  uint32_t rva;
  bool has_pdata;
  bool has_ehandler;
} UnwindFrameInfo;

static DWORD WINAPI pipe_reader_thread(LPVOID param) {
  PipeReader *pr = (PipeReader *)param;
  uint8_t tmp[4096];
  for (;;) {
    DWORD got = 0;
    BOOL ok = ReadFile(pr->pipe, tmp, (DWORD)sizeof(tmp), &got, NULL);
    if (!ok || got == 0) break;
    if (pr->len < pr->cap) {
      size_t take = (size_t)got;
      if (pr->len + take > pr->cap) {
        take = pr->cap - pr->len;
        pr->truncated = true;
      }
      if (take > 0) {
        memcpy(pr->data + pr->len, tmp, take);
        pr->len += take;
      }
    } else {
      pr->truncated = true;
    }
  }
  CloseHandle(pr->pipe);
  return 0;
}

static DWORD WINAPI pipe_stream_thread(LPVOID param) {
  PipeStream *ps = (PipeStream *)param;
  if (ps->src != NULL && ps->src != INVALID_HANDLE_VALUE) {
    DWORD ftype = GetFileType(ps->src);
    if (ftype == FILE_TYPE_PIPE || ftype == FILE_TYPE_DISK) {
      uint8_t tmp[65536];
      for (;;) {
        DWORD got = 0;
        if (!ReadFile(ps->src, tmp, (DWORD)sizeof(tmp), &got, NULL) || got == 0) break;
        DWORD off = 0;
        while (off < got) {
          DWORD wrote = 0;
          if (!WriteFile(ps->dst, tmp + off, got - off, &wrote, NULL) || wrote == 0) {
            CloseHandle(ps->dst);
            return 0;
          }
          off += wrote;
        }
      }
    }
  }
  CloseHandle(ps->dst);
  return 0;
}

static void print_json_string(const uint8_t *data, size_t len) {
  putchar('"');
  size_t i = 0;
  while (i < len) {
    uint8_t b = data[i];
    if (b == '"') {
      fputs("\\\"", stdout);
      i++;
    } else if (b == '\\') {
      fputs("\\\\", stdout);
      i++;
    } else if (b == '\b') {
      fputs("\\b", stdout);
      i++;
    } else if (b == '\f') {
      fputs("\\f", stdout);
      i++;
    } else if (b == '\n') {
      fputs("\\n", stdout);
      i++;
    } else if (b == '\r') {
      fputs("\\r", stdout);
      i++;
    } else if (b == '\t') {
      fputs("\\t", stdout);
      i++;
    } else if (b < 0x20 || b == 0x7f) {
      printf("\\u%04x", (unsigned)b);
      i++;
    } else if (b < 0x80) {
      putchar((int)b);
      i++;
    } else {
      size_t seq_len = 0;
      if ((b & 0xe0) == 0xc0 && i + 1 < len) {
        uint8_t b1 = data[i + 1];
        if (b >= 0xc2 && (b1 & 0xc0) == 0x80) seq_len = 2;
      } else if ((b & 0xf0) == 0xe0 && i + 2 < len) {
        uint8_t b1 = data[i + 1], b2 = data[i + 2];
        if ((b1 & 0xc0) == 0x80 && (b2 & 0xc0) == 0x80 &&
            !(b == 0xe0 && b1 < 0xa0) && !(b == 0xed && b1 >= 0xa0)) {
          seq_len = 3;
        }
      } else if ((b & 0xf8) == 0xf0 && i + 3 < len) {
        uint8_t b1 = data[i + 1], b2 = data[i + 2], b3 = data[i + 3];
        if ((b1 & 0xc0) == 0x80 && (b2 & 0xc0) == 0x80 && (b3 & 0xc0) == 0x80 &&
            !(b == 0xf0 && b1 < 0x90) && !(b == 0xf4 && b1 >= 0x90) && b <= 0xf4) {
          seq_len = 4;
        }
      }
      if (seq_len > 0) {
        fwrite(data + i, 1, seq_len, stdout);
        i += seq_len;
      } else {
        printf("\\u%04x", (unsigned)b);
        i++;
      }
    }
  }
  putchar('"');
}

static void print_json_cstr(const char *s) {
  if (!s) {
    fputs("null", stdout);
    return;
  }
  print_json_string((const uint8_t *)s, strlen(s));
}

static bool is_fatal_exception(DWORD code) {
  return code == EXCEPTION_ACCESS_VIOLATION ||
         code == EXCEPTION_STACK_OVERFLOW ||
         code == EXCEPTION_ILLEGAL_INSTRUCTION ||
         code == EXCEPTION_PRIV_INSTRUCTION ||
         code == EXCEPTION_INT_DIVIDE_BY_ZERO ||
         code == EXCEPTION_DATATYPE_MISALIGNMENT;
}

static const char *exception_name(DWORD code) {
  switch (code) {
    case EXCEPTION_ACCESS_VIOLATION: return "EXCEPTION_ACCESS_VIOLATION";
    case EXCEPTION_STACK_OVERFLOW: return "EXCEPTION_STACK_OVERFLOW";
    case EXCEPTION_ILLEGAL_INSTRUCTION: return "EXCEPTION_ILLEGAL_INSTRUCTION";
    case EXCEPTION_PRIV_INSTRUCTION: return "EXCEPTION_PRIV_INSTRUCTION";
    case EXCEPTION_INT_DIVIDE_BY_ZERO: return "EXCEPTION_INT_DIVIDE_BY_ZERO";
    case EXCEPTION_BREAKPOINT: return "EXCEPTION_BREAKPOINT";
    case EXCEPTION_SINGLE_STEP: return "EXCEPTION_SINGLE_STEP";
    default: return "EXCEPTION_UNKNOWN";
  }
}

static wchar_t *utf8_to_wide(const char *s) {
  int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
  if (n <= 0) return NULL;
  wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
  if (!w) return NULL;
  MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
  return w;
}

static char *wide_to_utf8(const wchar_t *w) {
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
  if (n <= 0) return NULL;
  char *s = (char *)malloc((size_t)n);
  if (!s) return NULL;
  WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
  return s;
}

/* Splits GetCommandLineW() using standard Win32 argv quoting rules (no shell32 dependency). */
static wchar_t **split_wide_cmdline(const wchar_t *cmd, int *out_argc) {
  size_t cap = 16;
  int count = 0;
  wchar_t **args = (wchar_t **)malloc(cap * sizeof(wchar_t *));
  if (!args) {
    *out_argc = 0;
    return NULL;
  }
  const wchar_t *p = cmd;
  while (*p) {
    while (*p == L' ' || *p == L'\t') p++;
    if (!*p) break;
    size_t acap = 64, alen = 0;
    wchar_t *arg = (wchar_t *)malloc(acap * sizeof(wchar_t));
    if (!arg) break;
    bool in_q = false;
    while (*p) {
      if (!in_q && (*p == L' ' || *p == L'\t')) break;
      if (*p == L'\\') {
        size_t bs = 0;
        while (*p == L'\\') { bs++; p++; }
        if (*p == L'"') {
          size_t emit_bs = bs / 2;
          if (alen + emit_bs + 2 >= acap) {
            acap = (alen + emit_bs + 64) * 2;
            arg = (wchar_t *)realloc(arg, acap * sizeof(wchar_t));
          }
          for (size_t k = 0; k < emit_bs; k++) arg[alen++] = L'\\';
          if (bs % 2 == 1) {
            arg[alen++] = L'"';
          } else {
            in_q = !in_q;
          }
          p++;
        } else {
          if (alen + bs + 2 >= acap) {
            acap = (alen + bs + 64) * 2;
            arg = (wchar_t *)realloc(arg, acap * sizeof(wchar_t));
          }
          for (size_t k = 0; k < bs; k++) arg[alen++] = L'\\';
        }
      } else if (*p == L'"') {
        in_q = !in_q;
        p++;
      } else {
        if (alen + 2 >= acap) {
          acap *= 2;
          arg = (wchar_t *)realloc(arg, acap * sizeof(wchar_t));
        }
        arg[alen++] = *p++;
      }
    }
    arg[alen] = L'\0';
    if ((size_t)count >= cap) {
      cap *= 2;
      args = (wchar_t **)realloc(args, cap * sizeof(wchar_t *));
    }
    args[count++] = arg;
  }
  *out_argc = count;
  return args;
}

static void append_quoted_arg(wchar_t **buf, size_t *len, size_t *cap, const wchar_t *arg) {
  size_t alen = wcslen(arg);
  bool need_quote = (alen == 0);
  for (size_t i = 0; i < alen; i++) {
    if (arg[i] == L' ' || arg[i] == L'\t' || arg[i] == L'"') {
      need_quote = true;
      break;
    }
  }
  size_t worst = *len + alen * 2 + 8;
  if (worst > *cap) {
    size_t ncap = worst * 2;
    wchar_t *nb = (wchar_t *)realloc(*buf, ncap * sizeof(wchar_t));
    if (!nb) return;
    *buf = nb;
    *cap = ncap;
  }
  if (*len > 0) (*buf)[(*len)++] = L' ';
  if (!need_quote) {
    memcpy(*buf + *len, arg, alen * sizeof(wchar_t));
    *len += alen;
    (*buf)[*len] = L'\0';
    return;
  }
  (*buf)[(*len)++] = L'"';
  size_t bs = 0;
  for (size_t i = 0; i < alen; i++) {
    if (arg[i] == L'\\') {
      bs++;
    } else if (arg[i] == L'"') {
      for (size_t k = 0; k < bs * 2 + 1; k++) (*buf)[(*len)++] = L'\\';
      (*buf)[(*len)++] = L'"';
      bs = 0;
    } else {
      for (size_t k = 0; k < bs; k++) (*buf)[(*len)++] = L'\\';
      bs = 0;
      (*buf)[(*len)++] = arg[i];
    }
  }
  for (size_t k = 0; k < bs * 2; k++) (*buf)[(*len)++] = L'\\';
  (*buf)[(*len)++] = L'"';
  (*buf)[*len] = L'\0';
}

#ifndef UNW_FLAG_NHANDLER
#define UNW_FLAG_NHANDLER 0x0
#endif

#if defined(_M_X64) || defined(__x86_64__)
/*
 * Walks the live suspended guest thread's stack using Windows's own `RtlVirtualUnwind`
 * over the guest image's real `.pdata` and `.xdata` tables (Plan v3 row 8/15 & AR4).
 */
static size_t probe_native_virtual_unwind(
    HANDLE hProcess,
    HANDLE hThread,
    uint64_t image_base,
    uint32_t image_size,
    UnwindFrameInfo *frames,
    size_t max_frames) {
  if (image_base == 0 || image_size < 0x1000 || image_size > 0x100000) return 0;

  CONTEXT ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.ContextFlags = CONTEXT_FULL;
  if (!GetThreadContext(hThread, &ctx)) return 0;

  uint8_t *local_img = (uint8_t *)malloc(image_size);
  if (!local_img) return 0;
  SIZE_T got = 0;
  if (!ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)image_base, local_img, image_size, &got) || got < 0x1000) {
    free(local_img);
    return 0;
  }

  /* Parse PE32+ Exception Directory (.pdata) from the live guest image. */
  uint32_t pe_off = 0;
  memcpy(&pe_off, local_img + 0x3c, sizeof(pe_off));
  if (pe_off + 4 + 20 + 240 > got) {
    free(local_img);
    return 0;
  }
  uint32_t pdata_rva = 0, pdata_size = 0;
  uint32_t dd_off = pe_off + 4 + 20 + 112;
  memcpy(&pdata_rva, local_img + dd_off + 3 * 8, 4);
  memcpy(&pdata_size, local_img + dd_off + 3 * 8 + 4, 4);
  if (pdata_rva == 0 || pdata_size == 0 || pdata_rva + pdata_size > got) {
    free(local_img);
    return 0;
  }

  /* Copy a 64 KiB window of the live guest stack into local memory for RtlVirtualUnwind. */
  const size_t stack_win = 65536;
  uint8_t *local_stack = (uint8_t *)malloc(stack_win);
  if (!local_stack) {
    free(local_img);
    return 0;
  }
  uint64_t guest_stack_base = (ctx.Rsp & ~0xFFFULL);
  if (guest_stack_base >= 0x1000) guest_stack_base -= 0x1000;
  SIZE_T stack_got = 0;
  /* Read page-by-page so an unmapped page above stack top doesn't abort the read. */
  memset(local_stack, 0, stack_win);
  for (size_t off = 0; off < stack_win; off += 4096) {
    SIZE_T pg = 0;
    if (ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)(guest_stack_base + off), local_stack + off, 4096, &pg) && pg > 0) {
      stack_got = off + pg;
    }
  }
  if (stack_got == 0) {
    free(local_stack);
    free(local_img);
    return 0;
  }

  int64_t stack_delta = (int64_t)((uintptr_t)local_stack) - (int64_t)guest_stack_base;
  CONTEXT walk = ctx;
  uint64_t cur_rip = walk.Rip;
  walk.Rsp = (DWORD64)((int64_t)walk.Rsp + stack_delta);
  if (walk.Rbp >= guest_stack_base && walk.Rbp < guest_stack_base + stack_win) {
    walk.Rbp = (DWORD64)((int64_t)walk.Rbp + stack_delta);
  }

  size_t count = 0;
  uint32_t n_rf = pdata_size / 12;
  const RUNTIME_FUNCTION *rfs = (const RUNTIME_FUNCTION *)(local_img + pdata_rva);

  while (count < max_frames && cur_rip >= image_base && cur_rip < image_base + image_size) {
    uint32_t rva = (uint32_t)(cur_rip - image_base);
    const RUNTIME_FUNCTION *found = NULL;
    for (uint32_t i = 0; i < n_rf; i++) {
      if (rva >= rfs[i].BeginAddress && rva < rfs[i].EndAddress) {
        found = &rfs[i];
        break;
      }
    }

    frames[count].rva = rva;
    frames[count].has_pdata = (found != NULL);
    frames[count].has_ehandler = false;
    if (found != NULL && found->UnwindData < got) {
      uint8_t flags = local_img[found->UnwindData] >> 3;
      frames[count].has_ehandler = ((flags & UNW_FLAG_EHANDLER) != 0);
    }
    count++;

    if (found != NULL) {
      RUNTIME_FUNCTION rf_copy = *found;
      PVOID handler_data = NULL;
      ULONG64 establisher_frame = 0;
      walk.Rip = (DWORD64)((uintptr_t)local_img + rva);
      RtlVirtualUnwind(
          UNW_FLAG_NHANDLER,
          (DWORD64)(uintptr_t)local_img,
          walk.Rip,
          &rf_copy,
          &walk,
          &handler_data,
          &establisher_frame,
          NULL);
      cur_rip = walk.Rip;
      if (walk.Rbp >= guest_stack_base && walk.Rbp < guest_stack_base + stack_win) {
        walk.Rbp = (DWORD64)((int64_t)walk.Rbp + stack_delta);
      }
    } else {
      /* Frameless leaf rule: return address sits at [RSP]. */
      if (walk.Rsp < (DWORD64)(uintptr_t)local_stack ||
          walk.Rsp + 8 > (DWORD64)(uintptr_t)(local_stack + stack_win)) {
        break;
      }
      uint64_t ret_ip = 0;
      memcpy(&ret_ip, (const void *)(uintptr_t)walk.Rsp, sizeof(ret_ip));
      walk.Rsp += 8;
      cur_rip = ret_ip;
    }
    if (cur_rip == 0) break;
  }

  free(local_stack);
  free(local_img);
  return count;
}
#elif defined(_M_ARM64) || defined(__aarch64__)
/*
 * Walks the live suspended ARM64 guest thread's stack using Windows's own `RtlVirtualUnwind`
 * over the guest image's real 8-byte ARM64 `.pdata` and `.xdata` tables (Plan v3 row 9/15 & AR4).
 */
static size_t probe_native_virtual_unwind(
    HANDLE hProcess,
    HANDLE hThread,
    uint64_t image_base,
    uint32_t image_size,
    UnwindFrameInfo *frames,
    size_t max_frames) {
  if (image_base == 0 || image_size < 0x1000 || image_size > 0x100000) return 0;

  CONTEXT ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.ContextFlags = CONTEXT_FULL;
  if (!GetThreadContext(hThread, &ctx)) return 0;

  uint8_t *local_img = (uint8_t *)malloc(image_size);
  if (!local_img) return 0;
  SIZE_T got = 0;
  if (!ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)image_base, local_img, image_size, &got) || got < 0x1000) {
    free(local_img);
    return 0;
  }

  /* Parse PE32+ Exception Directory (.pdata) from the live ARM64 guest image. */
  uint32_t pe_off = 0;
  memcpy(&pe_off, local_img + 0x3c, sizeof(pe_off));
  if (pe_off + 4 + 20 + 240 > got) {
    free(local_img);
    return 0;
  }
  uint32_t pdata_rva = 0, pdata_size = 0;
  uint32_t dd_off = pe_off + 4 + 20 + 112;
  memcpy(&pdata_rva, local_img + dd_off + 3 * 8, 4);
  memcpy(&pdata_size, local_img + dd_off + 3 * 8 + 4, 4);
  if (pdata_rva == 0 || pdata_size == 0 || (pdata_size % 8) != 0 || pdata_rva + pdata_size > got) {
    free(local_img);
    return 0;
  }

  /* Copy a 64 KiB window of the live guest stack into local memory for RtlVirtualUnwind. */
  const size_t stack_win = 65536;
  uint8_t *local_stack = (uint8_t *)malloc(stack_win);
  if (!local_stack) {
    free(local_img);
    return 0;
  }
  uint64_t guest_stack_base = (ctx.Sp & ~0xFFFULL);
  if (guest_stack_base >= 0x1000) guest_stack_base -= 0x1000;
  SIZE_T stack_got = 0;
  memset(local_stack, 0, stack_win);
  for (size_t off = 0; off < stack_win; off += 4096) {
    SIZE_T pg = 0;
    if (ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)(guest_stack_base + off), local_stack + off, 4096, &pg) && pg > 0) {
      stack_got = off + pg;
    }
  }
  if (stack_got == 0) {
    free(local_stack);
    free(local_img);
    return 0;
  }

  uint64_t local_stack_lo = (uint64_t)(uintptr_t)local_stack;
  uint64_t local_stack_hi = local_stack_lo + (uint64_t)stack_win;
  int64_t stack_delta = (int64_t)local_stack_lo - (int64_t)guest_stack_base;
  CONTEXT walk = ctx;
  uint64_t cur_pc = walk.Pc;
  walk.Sp = (DWORD64)((int64_t)walk.Sp + stack_delta);
  if (walk.Fp >= guest_stack_base && walk.Fp < guest_stack_base + stack_win) {
    walk.Fp = (DWORD64)((int64_t)walk.Fp + stack_delta);
  }

  size_t count = 0;
  uint32_t n_rf = pdata_size / 8;
  const RUNTIME_FUNCTION *rfs = (const RUNTIME_FUNCTION *)(local_img + pdata_rva);

  while (count < max_frames && cur_pc >= image_base && cur_pc < image_base + image_size) {
    uint32_t rva = (uint32_t)(cur_pc - image_base);
    uint32_t lookup_rva = (count > 0 && rva >= 4) ? (rva - 4) : rva;
    const RUNTIME_FUNCTION *found = NULL;
    bool found_eh = false;
    for (uint32_t i = 0; i < n_rf; i++) {
      uint32_t begin = rfs[i].BeginAddress;
      uint32_t udata = rfs[i].UnwindData;
      uint32_t flag = udata & 3U;
      uint32_t fn_len = 0;
      bool eh = false;
      if (flag == 0U) {
        if ((size_t)udata + 4 > got) continue;
        uint32_t xhdr = 0;
        memcpy(&xhdr, local_img + udata, sizeof(xhdr));
        fn_len = (xhdr & 0x3FFFFU) * 4U;
        eh = ((xhdr & (1U << 20)) != 0U);
      } else if (flag == 1U || flag == 2U) {
        fn_len = ((udata >> 2) & 0x7FFU) * 4U;
      } else {
        continue;
      }
      if (fn_len > 0U && lookup_rva >= begin && lookup_rva < begin + fn_len) {
        found = &rfs[i];
        found_eh = eh;
        break;
      }
    }

    frames[count].rva = rva;
    frames[count].has_pdata = (found != NULL);
    frames[count].has_ehandler = found_eh;
    count++;

    if (found != NULL) {
      RUNTIME_FUNCTION rf_copy = *found;
      PVOID handler_data = NULL;
      ULONG64 establisher_frame = 0;
      walk.Pc = (DWORD64)((uintptr_t)local_img + lookup_rva);
      RtlVirtualUnwind(
          UNW_FLAG_NHANDLER,
          (DWORD64)(uintptr_t)local_img,
          walk.Pc,
          &rf_copy,
          &walk,
          &handler_data,
          &establisher_frame,
          NULL);
      cur_pc = walk.Pc;
      if (!(walk.Fp >= local_stack_lo && walk.Fp < local_stack_hi) &&
          walk.Fp >= guest_stack_base && walk.Fp < guest_stack_base + stack_win) {
        walk.Fp = (DWORD64)((int64_t)walk.Fp + stack_delta);
      }
      if (!(walk.Sp >= local_stack_lo && walk.Sp < local_stack_hi) &&
          walk.Sp >= guest_stack_base && walk.Sp < guest_stack_base + stack_win) {
        walk.Sp = (DWORD64)((int64_t)walk.Sp + stack_delta);
      }
    } else {
      /* ARM64 frameless leaf rule: return address lives in LR (`walk.Lr`). */
      if (walk.Lr == 0 || walk.Lr == cur_pc) break;
      cur_pc = walk.Lr;
      walk.Pc = cur_pc;
    }
    if (cur_pc == 0) break;
  }

  free(local_stack);
  free(local_img);
  return count;
}
#endif

static uint32_t read_guest_image_size(HANDLE hProcess, uint64_t image_base) {
  uint8_t hdr[0x400];
  SIZE_T got = 0;
  if (!ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)image_base, hdr, sizeof(hdr), &got) || got < 0x200) {
    return 0;
  }
  uint32_t pe_off = 0;
  memcpy(&pe_off, hdr + 0x3c, 4);
  if (pe_off + 4 + 20 + 60 > got) return 0;
  uint32_t sz = 0;
  memcpy(&sz, hdr + pe_off + 4 + 20 + 56, 4);
  return sz;
}

int main(int argc, char **argv) {
  (void)argc;
  (void)argv;
  int wargc = 0;
  wchar_t **wargv = split_wide_cmdline(GetCommandLineW(), &wargc);
  char **uargv = (char **)calloc((size_t)(wargc > 0 ? wargc : 1), sizeof(char *));
  for (int i = 0; i < wargc; i++) {
    uargv[i] = wide_to_utf8(wargv[i]);
  }
  int eff_argc = wargc;
  char **eff_argv = uargv;

  DWORD timeout_ms = 5000;
  size_t memory_mb = 64;
  size_t max_output = 1048576;
  bool use_acg = true;
  bool debug_events = false;
  bool unwind_probe = false;

  int argi = 1;
  while (argi < eff_argc) {
    if (strcmp(eff_argv[argi], "--") == 0) {
      argi++;
      break;
    } else if (strcmp(eff_argv[argi], "--timeout-ms") == 0 && argi + 1 < eff_argc) {
      timeout_ms = (DWORD)strtoul(eff_argv[++argi], NULL, 10);
      argi++;
    } else if (strcmp(eff_argv[argi], "--memory-mb") == 0 && argi + 1 < eff_argc) {
      memory_mb = (size_t)strtoull(eff_argv[++argi], NULL, 10);
      argi++;
    } else if (strcmp(eff_argv[argi], "--max-output") == 0 && argi + 1 < eff_argc) {
      max_output = (size_t)strtoull(eff_argv[++argi], NULL, 10);
      argi++;
    } else if (strcmp(eff_argv[argi], "--no-acg") == 0) {
      use_acg = false;
      argi++;
    } else if (strcmp(eff_argv[argi], "--debug-events") == 0) {
      debug_events = true;
      argi++;
    } else if (strcmp(eff_argv[argi], "--unwind-probe") == 0) {
      unwind_probe = true;
      debug_events = true;
      argi++;
    } else if (eff_argv[argi][0] == '-') {
      fputs("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"unknown flag\"}\n", stdout);
      return 2;
    } else {
      break;
    }
  }

  if (argi >= eff_argc) {
    fputs("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"missing PE executable path\"}\n", stdout);
    return 2;
  }

  wchar_t *exe_path = utf8_to_wide(eff_argv[argi]);
  if (!exe_path) {
    fputs("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"invalid UTF-8 executable path\"}\n", stdout);
    return 2;
  }

  size_t cmd_len = 0, cmd_cap = 256;
  wchar_t *cmd_line = (wchar_t *)calloc(cmd_cap, sizeof(wchar_t));
  if (!cmd_line) {
    free(exe_path);
    fputs("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"oom\"}\n", stdout);
    return 1;
  }
  for (int i = argi; i < eff_argc; i++) {
    append_quoted_arg(&cmd_line, &cmd_len, &cmd_cap, wargv[i]);
  }

  SECURITY_ATTRIBUTES sa;
  memset(&sa, 0, sizeof(sa));
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE hInRead = NULL, hInWrite = NULL;
  HANDLE hOutRead = NULL, hOutWrite = NULL;
  HANDLE hErrRead = NULL, hErrWrite = NULL;
  if (!CreatePipe(&hInRead, &hInWrite, &sa, 0) ||
      !CreatePipe(&hOutRead, &hOutWrite, &sa, 0) ||
      !CreatePipe(&hErrRead, &hErrWrite, &sa, 0)) {
    fputs("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"CreatePipe failed\"}\n", stdout);
    free(exe_path);
    free(cmd_line);
    return 1;
  }
  SetHandleInformation(hInWrite, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(hOutRead, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(hErrRead, HANDLE_FLAG_INHERIT, 0);

  /* Create and configure non-admin Job Object (fail closed if any control cannot be applied). */
  HANDLE hJob = CreateJobObjectW(NULL, NULL);
  if (hJob == NULL) {
    DWORD je = GetLastError();
    CloseHandle(hInRead); CloseHandle(hInWrite);
    CloseHandle(hOutRead); CloseHandle(hOutWrite);
    CloseHandle(hErrRead); CloseHandle(hErrWrite);
    printf("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"CreateJobObjectW failed\",\"win32_error\":%lu}\n",
           (unsigned long)je);
    free(exe_path);
    free(cmd_line);
    return 1;
  }
  {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_PROCESS_MEMORY |
        JOB_OBJECT_LIMIT_JOB_TIME;
    jeli.BasicLimitInformation.ActiveProcessLimit = 1;
    jeli.BasicLimitInformation.PerJobUserTimeLimit.QuadPart = (LONGLONG)timeout_ms * 10000LL;
    jeli.ProcessMemoryLimit = memory_mb * 1024ULL * 1024ULL;
    JOBOBJECT_BASIC_UI_RESTRICTIONS jui;
    memset(&jui, 0, sizeof(jui));
    jui.UIRestrictionsClass = 0x000000FF;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)) ||
        !SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &jui, sizeof(jui))) {
      DWORD je = GetLastError();
      CloseHandle(hJob);
      CloseHandle(hInRead); CloseHandle(hInWrite);
      CloseHandle(hOutRead); CloseHandle(hOutWrite);
      CloseHandle(hErrRead); CloseHandle(hErrWrite);
      printf("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"SetInformationJobObject failed\",\"win32_error\":%lu}\n",
             (unsigned long)je);
      free(exe_path);
      free(cmd_line);
      return 1;
    }
  }

  /* Prepare StartupInfoEx with required ACG + DEP + FORCE_RELOCATE_IMAGES unless caller passed --no-acg. */
  DWORD create_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
  if (debug_events) create_flags |= DEBUG_ONLY_THIS_PROCESS;

  PROCESS_INFORMATION pi;
  memset(&pi, 0, sizeof(pi));
  bool acg_applied = false;
  bool force_reloc_applied = false;
  BOOL created = FALSE;
  DWORD last_err = 0;

  STARTUPINFOEXW siex;
  memset(&siex, 0, sizeof(siex));
  siex.StartupInfo.cb = sizeof(siex);
  siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  siex.StartupInfo.hStdInput = hInRead;
  siex.StartupInfo.hStdOutput = hOutWrite;
  siex.StartupInfo.hStdError = hErrWrite;

  LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
  uint64_t mit_val = 0;
  if (use_acg) {
    mit_val = PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE |
              PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE |
              PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON |
              PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON;
    SIZE_T attr_sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
    attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_sz);
    if (!attr_list ||
        !InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_sz) ||
        !UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            &mit_val,
            sizeof(mit_val),
            NULL,
            NULL)) {
      DWORD me = GetLastError();
      if (attr_list) {
        DeleteProcThreadAttributeList(attr_list);
        free(attr_list);
      }
      CloseHandle(hJob);
      CloseHandle(hInRead); CloseHandle(hInWrite);
      CloseHandle(hOutRead); CloseHandle(hOutWrite);
      CloseHandle(hErrRead); CloseHandle(hErrWrite);
      printf("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"ACG/FORCE_RELOCATE mitigation setup failed\",\"win32_error\":%lu}\n",
             (unsigned long)me);
      free(exe_path);
      free(cmd_line);
      return 1;
    }
    siex.lpAttributeList = attr_list;
    create_flags |= EXTENDED_STARTUPINFO_PRESENT;
  }

  created = CreateProcessW(
      exe_path,
      cmd_line,
      NULL,
      NULL,
      TRUE,
      create_flags,
      NULL,
      NULL,
      &siex.StartupInfo,
      &pi);
  last_err = GetLastError();

  if (attr_list) {
    DeleteProcThreadAttributeList(attr_list);
    free(attr_list);
  }
  if (created && use_acg) {
    acg_applied = true;
    force_reloc_applied = true;
  }

  CloseHandle(hInRead);
  CloseHandle(hOutWrite);
  CloseHandle(hErrWrite);

  if (!created) {
    CloseHandle(hInWrite);
    CloseHandle(hOutRead);
    CloseHandle(hErrRead);
    CloseHandle(hJob);
    printf("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"%s\",\"win32_error\":%lu}\n",
           use_acg ? "CreateProcessW failed with ACG/FORCE_RELOCATE policy" : "CreateProcessW failed",
           (unsigned long)last_err);
    free(exe_path);
    free(cmd_line);
    return 1;
  }

  if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
    DWORD ae = GetLastError();
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 1000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hJob);
    CloseHandle(hInWrite);
    CloseHandle(hOutRead);
    CloseHandle(hErrRead);
    printf("{\"ok\":false,\"outcome\":\"exec_error\",\"error\":\"AssignProcessToJobObject failed\",\"win32_error\":%lu}\n",
           (unsigned long)ae);
    free(exe_path);
    free(cmd_line);
    return 1;
  }

  PipeReader out_pr = { hOutRead, (uint8_t *)malloc(max_output > 0 ? max_output : 1), 0, max_output, false };
  PipeReader err_pr = { hErrRead, (uint8_t *)malloc(max_output > 0 ? max_output : 1), 0, max_output, false };
  PipeStream in_ps = { GetStdHandle(STD_INPUT_HANDLE), hInWrite };

  HANDLE t_out = CreateThread(NULL, 0, pipe_reader_thread, &out_pr, 0, NULL);
  HANDLE t_err = CreateThread(NULL, 0, pipe_reader_thread, &err_pr, 0, NULL);
  HANDLE t_in = CreateThread(NULL, 0, pipe_stream_thread, &in_ps, 0, NULL);

  ULONGLONG start_tick = GetTickCount64();
  ResumeThread(pi.hThread);

  const char *outcome = "exited";
  DWORD exit_code = 0;
  DWORD fault_code = 0;
  uint64_t fault_pc = 0;
  uint64_t guest_image_base = 0;
  uint32_t guest_image_size = 0;
  bool fault_in_image = false;
  bool saw_startup_bp = false;
  UnwindFrameInfo unwind_frames[16];
  size_t unwind_count = 0;

  if (debug_events) {
    bool running = true;
    while (running) {
      ULONGLONG elapsed = GetTickCount64() - start_tick;
      if (elapsed >= (ULONGLONG)timeout_ms) {
        outcome = "timeout";
        TerminateProcess(pi.hProcess, 0xC0000194);
        break;
      }
      DWORD wait_slice = (DWORD)((ULONGLONG)timeout_ms - elapsed);
      if (wait_slice > 100) wait_slice = 100;

      DEBUG_EVENT ev;
      if (!WaitForDebugEvent(&ev, wait_slice)) continue;
      DWORD cont = DBG_CONTINUE;

      switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
          guest_image_base = (uint64_t)(uintptr_t)ev.u.CreateProcessInfo.lpBaseOfImage;
          guest_image_size = read_guest_image_size(pi.hProcess, guest_image_base);
          if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
          break;
        case LOAD_DLL_DEBUG_EVENT:
          if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
          break;
        case EXIT_PROCESS_DEBUG_EVENT:
          exit_code = ev.u.ExitProcess.dwExitCode;
          running = false;
          break;
        case EXCEPTION_DEBUG_EVENT: {
          DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
          uint64_t pc = (uint64_t)(uintptr_t)ev.u.Exception.ExceptionRecord.ExceptionAddress;
          bool in_img = (guest_image_base != 0 && pc >= guest_image_base && pc < guest_image_base + guest_image_size);
          if (!saw_startup_bp && code == EXCEPTION_BREAKPOINT) {
            saw_startup_bp = true;
            cont = DBG_CONTINUE;
          } else if (code == EXCEPTION_BREAKPOINT || code == EXCEPTION_SINGLE_STEP) {
            outcome = "trap";
            fault_code = code;
            fault_pc = pc;
            fault_in_image = in_img;
#if defined(_M_X64) || defined(__x86_64__) || defined(_M_ARM64) || defined(__aarch64__)
            if (unwind_probe) {
              HANDLE hEvThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, ev.dwThreadId);
              if (hEvThread) {
                unwind_count = probe_native_virtual_unwind(
                    pi.hProcess, hEvThread, guest_image_base, guest_image_size, unwind_frames, 16);
                CloseHandle(hEvThread);
              }
            }
#endif
            TerminateProcess(pi.hProcess, code);
            running = false;
          } else if (is_fatal_exception(code) && (in_img || !ev.u.Exception.dwFirstChance)) {
            outcome = "fault";
            fault_code = code;
            fault_pc = pc;
            fault_in_image = in_img;
#if defined(_M_X64) || defined(__x86_64__) || defined(_M_ARM64) || defined(__aarch64__)
            if (unwind_probe) {
              HANDLE hEvThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, ev.dwThreadId);
              if (hEvThread) {
                unwind_count = probe_native_virtual_unwind(
                    pi.hProcess, hEvThread, guest_image_base, guest_image_size, unwind_frames, 16);
                CloseHandle(hEvThread);
              }
            }
#endif
            TerminateProcess(pi.hProcess, code);
            running = false;
          } else {
            /* Pass harmless internal DLL first-chance exceptions back to the DLL handler (S4). */
            cont = DBG_EXCEPTION_NOT_HANDLED;
          }
          break;
        }
        default:
          break;
      }
      ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    DebugActiveProcessStop(pi.dwProcessId);
    WaitForSingleObject(pi.hProcess, 1000);
    if (strcmp(outcome, "exited") == 0) {
      GetExitCodeProcess(pi.hProcess, &exit_code);
    }
  } else {
    DWORD wr = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wr == WAIT_TIMEOUT) {
      outcome = "timeout";
      TerminateProcess(pi.hProcess, 0xC0000194);
      WaitForSingleObject(pi.hProcess, 1000);
    } else {
      GetExitCodeProcess(pi.hProcess, &exit_code);
      if (exit_code == EXCEPTION_BREAKPOINT || exit_code == EXCEPTION_SINGLE_STEP) {
        outcome = "trap";
        fault_code = exit_code;
      } else if (is_fatal_exception(exit_code)) {
        outcome = "fault";
        fault_code = exit_code;
      }
    }
  }

  ULONGLONG wall_ms = GetTickCount64() - start_tick;
  if (hJob) {
    TerminateJobObject(hJob, 1);
    CloseHandle(hJob);
  }
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);

  if (t_in) {
    WaitForSingleObject(t_in, 1000);
    CloseHandle(t_in);
  }
  if (t_out) {
    WaitForSingleObject(t_out, 2000);
    CloseHandle(t_out);
  }
  if (t_err) {
    WaitForSingleObject(t_err, 2000);
    CloseHandle(t_err);
  }

  printf("{\"ok\":true,\"outcome\":");
  print_json_cstr(outcome);
  printf(",\"exit\":%lu", (unsigned long)exit_code);
  if (fault_code != 0) {
    printf(",\"fault_code\":\"0x%08lX\",\"fault_name\":", (unsigned long)fault_code);
    print_json_cstr(exception_name(fault_code));
    printf(",\"fault_in_image\":%s", fault_in_image ? "true" : "false");
    if (fault_pc != 0 && guest_image_base != 0 && fault_in_image) {
      printf(",\"fault_rva\":\"0x%llX\"", (unsigned long long)(fault_pc - guest_image_base));
    }
  }
  if (guest_image_base != 0) {
    printf(",\"image_base\":\"0x%llX\",\"relocated\":%s",
           (unsigned long long)guest_image_base,
           guest_image_base != 0x140000000ULL ? "true" : "false");
  }
  printf(",\"saw_startup_breakpoint\":%s", saw_startup_bp ? "true" : "false");
  printf(",\"acg_applied\":%s,\"force_reloc_applied\":%s",
         acg_applied ? "true" : "false",
         force_reloc_applied ? "true" : "false");
  printf(",\"wall_ms\":%llu", (unsigned long long)wall_ms);
  if (unwind_probe) {
    printf(",\"unwind_frames\":[");
    for (size_t i = 0; i < unwind_count; i++) {
      if (i > 0) putchar(',');
      printf("{\"rva\":\"0x%X\",\"has_pdata\":%s,\"has_ehandler\":%s}",
             (unsigned)unwind_frames[i].rva,
             unwind_frames[i].has_pdata ? "true" : "false",
             unwind_frames[i].has_ehandler ? "true" : "false");
    }
    putchar(']');
  }
  printf(",\"stdout_truncated\":%s,\"stderr_truncated\":%s,\"stdout\":",
         out_pr.truncated ? "true" : "false",
         err_pr.truncated ? "true" : "false");
  print_json_string(out_pr.data ? out_pr.data : (const uint8_t *)"", out_pr.len);
  printf(",\"stderr\":");
  print_json_string(err_pr.data ? err_pr.data : (const uint8_t *)"", err_pr.len);
  printf("}\n");

  free(out_pr.data);
  free(err_pr.data);
  free(exe_path);
  free(cmd_line);
  return 0;
}
