/*
 * Linux aarch64 (arm64) architecture descriptor for guest-exec.
 *
 * Provides the target ELF machine, seccomp audit arch, register layout, entry stubs,
 * trap classification, and NT_ARM_HW_BREAK / NT_ARM_HW_WATCH hardware debug register routines.
 */
#ifndef ZEROLANG_GUEST_ARCH_ARM64_H
#define ZEROLANG_GUEST_ARCH_ARM64_H

#include <asm/ptrace.h>
#include <elf.h>
#include <sys/uio.h>

#define GUEST_ARCH_NAME "linux-aarch64"
#define GUEST_SUPPORTS_ENTRY_REGS 0
#define GUEST_ENTRY_REG_COUNT 0
#define GUEST_ELF_MACHINE 183
#define GUEST_AUDIT_ARCH AUDIT_ARCH_AARCH64

static inline uint64_t guest_page_bytes(void) {
  static uint64_t cached = 0;
  if (cached == 0) {
    long ps = sysconf(_SC_PAGESIZE);
    cached = ps > 0 ? (uint64_t)ps : (uint64_t)4096;
  }
  return cached;
}

#define GUEST_PAGE_BYTES guest_page_bytes()
#define GUEST_NGREGS 32
#define GUEST_REG_SP_INDEX 31
#define GUEST_NSTEP_FIELDS 11
#define GUEST_HW_SLOTS 4
#define GUEST_HW_NEEDS_STEP_REARM 1

typedef struct user_pt_regs guest_regs_t;

/* Register order reported in fault records: x0..x30, sp. */
static const char *const REG_NAMES[GUEST_NGREGS] = {
    "x0",  "x1",  "x2",  "x3",  "x4",  "x5",  "x6",  "x7",  "x8",  "x9",  "x10",
    "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21",
    "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
};

static const char *const STEP_NAMES[GUEST_NSTEP_FIELDS] = {
    "offset", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "sp", "nzcv",
};

/* ---- guest entry ----------------------------------------------------- */

/*
 * Set the leaf ABI registers (x0 = buf, x1 = len, sp = stack top), zero caller-saved
 * scratch registers and NZCV, then call the guest. Two `brk #0` traps bracket the guest:
 * the first tells the parent the guest is about to start, and the second tells it the guest
 * returned with its result in x0.
 *
 * Visibility is hidden (not static) so clang's default PIE code generation resolves PC-relative
 * `adrp` + `:lo12:` references directly without GOT indirection.
 */
__attribute__((visibility("hidden"), used)) void *g_entry_code;
__attribute__((visibility("hidden"), used)) void *g_entry_buf;
__attribute__((visibility("hidden"), used)) void *g_entry_stack;
__attribute__((visibility("hidden"), used)) uint64_t g_entry_len;
__attribute__((visibility("hidden"), used)) uint64_t g_entry_x2;
__attribute__((visibility("hidden"), used)) int64_t g_foreign_ret_stack_off = -1;

extern char guest_stub_entry[];
extern char guest_trap_after_setup[];
extern char guest_trap_on_return[];
extern char guest_elf_entry[];
extern char guest_elf_trap[];

__asm__(".text\n"
        ".globl guest_stub_entry\n"
        "guest_stub_entry:\n"
        "  adrp x16, g_entry_buf\n"
        "  ldr  x0, [x16, :lo12:g_entry_buf]\n"
        "  adrp x16, g_entry_len\n"
        "  ldr  x1, [x16, :lo12:g_entry_len]\n"
        "  adrp x16, g_entry_stack\n"
        "  ldr  x16, [x16, :lo12:g_entry_stack]\n"
        "  mov  sp, x16\n"
        "  adrp x16, g_entry_code\n"
        "  ldr  x16, [x16, :lo12:g_entry_code]\n"
        "  adrp x17, g_entry_x2\n"
        "  ldr  x2, [x17, :lo12:g_entry_x2]\n"
        "  mov  x3, #0\n"
        "  mov  x4, #0\n"
        "  mov  x5, #0\n"
        "  mov  x6, #0\n"
        "  mov  x7, #0\n"
        "  mov  x8, #0\n"
        "  mov  x9, #0\n"
        "  mov  x10, #0\n"
        "  mov  x11, #0\n"
        "  mov  x12, #0\n"
        "  mov  x13, #0\n"
        "  mov  x14, #0\n"
        "  mov  x15, #0\n"
        "  mov  x17, #0\n"
        "  mov  x19, #0\n"
        "  mov  x20, #0\n"
        "  mov  x21, #0\n"
        "  mov  x22, #0\n"
        "  mov  x23, #0\n"
        "  mov  x24, #0\n"
        "  mov  x25, #0\n"
        "  mov  x26, #0\n"
        "  mov  x27, #0\n"
        "  mov  x28, #0\n"
        "  mov  x29, #0\n"
        "  msr  nzcv, xzr\n"
        ".globl guest_trap_after_setup\n"
        "guest_trap_after_setup:\n"
        "  brk  #0\n"
        "  blr  x16\n"
        "  adrp x16, g_foreign_ret_stack_off\n"
        "  ldr  x16, [x16, :lo12:g_foreign_ret_stack_off]\n"
        "  cmp  x16, #0\n"
        "  b.lt 1f\n"
        "  ldr  x0, [sp, x16]\n"
        "1:\n"
        ".globl guest_trap_on_return\n"
        "guest_trap_on_return:\n"
        "  brk  #0\n"
        "  mov  x8, #94\n"
        "  mov  x0, #0\n"
        "  svc  #0\n"
        "  .inst 0x00000000\n");

static void __attribute__((noreturn)) enter_guest(void) {
  void (*stub)(void) = (void (*)(void))(uintptr_t)guest_stub_entry;
  stub();
  __builtin_unreachable();
}

/*
 * A whole static ELF64 program is entered with `sp` pointing to the kernel-layout argc/argv/auxv
 * vector and `x0` zeroed (`rtld_fini` is null for a static image with no dynamic loader).
 */
__attribute__((visibility("hidden"), used)) uint64_t g_elf_rip;
__attribute__((visibility("hidden"), used)) uint64_t g_elf_rsp;

__asm__(".text\n"
        ".globl guest_elf_entry\n"
        "guest_elf_entry:\n"
        "  adrp x16, g_elf_rsp\n"
        "  ldr  x16, [x16, :lo12:g_elf_rsp]\n"
        "  mov  sp, x16\n"
        "  adrp x16, g_elf_rip\n"
        "  ldr  x16, [x16, :lo12:g_elf_rip]\n"
        "  mov  x0, #0\n"
        "  mov  x1, #0\n"
        "  mov  x2, #0\n"
        "  mov  x3, #0\n"
        "  mov  x4, #0\n"
        "  mov  x5, #0\n"
        "  mov  x6, #0\n"
        "  mov  x7, #0\n"
        "  mov  x8, #0\n"
        "  mov  x9, #0\n"
        "  mov  x10, #0\n"
        "  mov  x11, #0\n"
        "  mov  x12, #0\n"
        "  mov  x13, #0\n"
        "  mov  x14, #0\n"
        "  mov  x15, #0\n"
        "  mov  x17, #0\n"
        "  mov  x19, #0\n"
        "  mov  x20, #0\n"
        "  mov  x21, #0\n"
        "  mov  x22, #0\n"
        "  mov  x23, #0\n"
        "  mov  x24, #0\n"
        "  mov  x25, #0\n"
        "  mov  x26, #0\n"
        "  mov  x27, #0\n"
        "  mov  x28, #0\n"
        "  mov  x29, #0\n"
        "  mov  x30, #0\n"
        "  msr  nzcv, xzr\n"
        ".globl guest_elf_trap\n"
        "guest_elf_trap:\n"
        "  brk  #0\n"
        "  br   x16\n");

static void __attribute__((noreturn)) enter_program(uint64_t entry, uint64_t rsp) {
  g_elf_rip = entry;
  g_elf_rsp = rsp;
  void (*stub)(void) = (void (*)(void))(uintptr_t)guest_elf_entry;
  stub();
  __builtin_unreachable();
}

/* ---- register access ------------------------------------------------- */

static inline int guest_get_regs(int pid, guest_regs_t *regs) {
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof *regs};
  return ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0 ? 0 : -1;
}

static inline int guest_set_regs(int pid, const guest_regs_t *regs) {
  struct iovec iov = {.iov_base = (void *)regs, .iov_len = sizeof *regs};
  return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0 ? 0 : -1;
}

static inline uint64_t guest_reg_pc(const guest_regs_t *r) { return (uint64_t)r->pc; }
static inline uint64_t guest_reg_sp(const guest_regs_t *r) { return (uint64_t)r->sp; }
/* The number of the syscall the guest is in, or was refused: the register the calling
 * convention passes it in, which a SIGSYS stop leaves intact for the supervisor. */
static inline uint64_t guest_reg_syscall_nr(const guest_regs_t *r) { return (uint64_t)r->regs[8]; }

static inline uint64_t guest_reg_ret(const guest_regs_t *r) { return (uint64_t)r->regs[0]; }

static inline void guest_regs_from_ptrace(const guest_regs_t *r, uint64_t out[GUEST_NGREGS]) {
  for (int i = 0; i < 31; i++) out[i] = (uint64_t)r->regs[i];
  out[31] = (uint64_t)r->sp;
}

static inline void guest_trace_step_from_regs(const guest_regs_t *r, uint64_t offset,
                                              uint64_t out[GUEST_NSTEP_FIELDS]) {
  uint64_t step[GUEST_NSTEP_FIELDS] = {
      offset,
      (uint64_t)r->regs[0],
      (uint64_t)r->regs[1],
      (uint64_t)r->regs[2],
      (uint64_t)r->regs[3],
      (uint64_t)r->regs[4],
      (uint64_t)r->regs[5],
      (uint64_t)r->regs[6],
      (uint64_t)r->regs[7],
      (uint64_t)r->sp,
      (uint64_t)(r->pstate & 0xF0000000u),
  };
  memcpy(out, step, sizeof step);
}

/* ---- trap classification --------------------------------------------- */

static inline uint32_t guest_arm64_rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int guest_arm64_is_brk(uint32_t word) { return (word & 0xFFE0001Fu) == 0xD4200000u; }

/* On AArch64 `brk #0` leaves PC at the `brk` instruction itself (unlike x86-64 `int3`, which
 * advances RIP past the byte). The parent advances PC by 4 bytes after observing a stub trap. */
static inline uint64_t guest_stub_after_trap(const void *label) {
  return (uint64_t)(uintptr_t)label + 4;
}

static inline int guest_is_stub_trap(uint64_t pc, const void *label) {
  return pc == (uint64_t)(uintptr_t)label;
}

static inline int guest_advance_past_stub_trap(int pid, guest_regs_t *regs) {
  regs->pc += 4;
  return guest_set_regs(pid, regs);
}

/* Whether a SIGTRAP stop at `pc` came from a `brk #imm` instruction the guest executed at
 * `prev_pc`. A synchronous `brk` exception leaves PC at the instruction itself (`pc == prev_pc`). */
static inline int guest_trap_at(const uint8_t *code, uint64_t code_len, uint64_t base, uint64_t prev_pc,
                                uint64_t pc) {
  if (pc != prev_pc || pc < base || pc - base + 4 > code_len) return 0;
  return guest_arm64_is_brk(guest_arm64_rd32(code + (pc - base)));
}

static inline void guest_adjust_trap_pc(const uint8_t *code, uint64_t code_len, uint64_t base,
                                        uint64_t pc, uint64_t *fault_pc, int *offset_known) {
  if (pc >= base && pc - base + 4 <= code_len && guest_arm64_is_brk(guest_arm64_rd32(code + (pc - base)))) {
    *fault_pc = pc;
    *offset_known = 1;
  }
}

/* Whether the current SIGTRAP stop came from a software breakpoint (`brk #imm`), as opposed to
 * a single-step (`TRAP_TRACE = 2`) or hardware debug register (`TRAP_HWBKPT = 4`). */
static inline int guest_is_brkpt_stop(int pid) {
  siginfo_t si;
  memset(&si, 0, sizeof si);
  if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) != 0) return 0;
  return si.si_code == 1 /* TRAP_BRKPT */;
}

/* ---- hardware debug registers ---------------------------------------- */

typedef struct {
  uint64_t addr;
  /* The offset the caller named for an execute slot, in the bytes it gave the run. */
  uint64_t image_off;
  /* 1 = execute, 2 = write, 3 = read or write; 0 leaves the slot empty. */
  int kind;
  /* 1, 2, 4, or 8 bytes. */
  int len;
  /* True while `addr` is still an offset from the code base the child maps. */
  int relative;
} hw_slot;

typedef struct {
  hw_slot slot[GUEST_HW_SLOTS];
  int count;
} hw_config;

static inline int guest_set_arm64_hw_state(int pid, int note, const struct user_hwdebug_state *state, int nregs) {
  size_t len = offsetof(struct user_hwdebug_state, dbg_regs) + (size_t)nregs * sizeof state->dbg_regs[0];
  struct iovec iov = {.iov_base = (void *)state, .iov_len = len};
  return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)note, &iov) == 0 ? 0 : -1;
}

static inline int guest_arm_debug_regs(int pid, const hw_config *cfg, int *armed) {
  *armed = 0;
  if (cfg->count == 0) return 0;

  struct user_hwdebug_state bp_probe, wp_probe;
  memset(&bp_probe, 0, sizeof bp_probe);
  memset(&wp_probe, 0, sizeof wp_probe);
  struct iovec iov_bp = {.iov_base = &bp_probe, .iov_len = sizeof bp_probe};
  struct iovec iov_wp = {.iov_base = &wp_probe, .iov_len = sizeof wp_probe};
  int bp_cap = 0, wp_cap = 0;
  if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_ARM_HW_BREAK, &iov_bp) == 0)
    bp_cap = (int)(bp_probe.dbg_info & 0xFFu);
  if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov_wp) == 0)
    wp_cap = (int)(wp_probe.dbg_info & 0xFFu);

  struct user_hwdebug_state bp_state, wp_state;
  memset(&bp_state, 0, sizeof bp_state);
  memset(&wp_state, 0, sizeof wp_state);
  int bp_n = 0, wp_n = 0;

  for (int i = 0; i < GUEST_HW_SLOTS; i++) {
    const hw_slot *slot = &cfg->slot[i];
    if (slot->kind == 0) continue;
    if (slot->kind == 1) {
      if ((slot->addr & 3u) != 0 || bp_n >= bp_cap || bp_n >= 16) return -1;
      bp_state.dbg_regs[bp_n].addr = slot->addr;
      bp_state.dbg_regs[bp_n].ctrl = (0xFu << 5) | (2u << 1) | 1u; /* 4B BAS, EL0, enable */
      bp_n++;
    } else {
      if (wp_n >= wp_cap || wp_n >= 16) return -1;
      uint64_t base = slot->addr & ~(uint64_t)7;
      unsigned shift = (unsigned)(slot->addr & 7u);
      unsigned bas = (((1u << slot->len) - 1u) << shift) & 0xFFu;
      unsigned lsc = slot->kind == 2 ? 2u : 3u; /* 2 = store, 3 = load+store */
      wp_state.dbg_regs[wp_n].addr = base;
      wp_state.dbg_regs[wp_n].ctrl = (bas << 5) | (lsc << 3) | (2u << 1) | 1u;
      wp_n++;
    }
  }

  if (bp_n > 0 && guest_set_arm64_hw_state(pid, NT_ARM_HW_BREAK, &bp_state, bp_n) != 0) return -1;
  if (wp_n > 0 && guest_set_arm64_hw_state(pid, NT_ARM_HW_WATCH, &wp_state, wp_n) != 0) return -1;
  *armed = bp_n + wp_n;
  return 0;
}

static inline int guest_disarm_debug_regs(int pid, const hw_config *cfg, int mask) {
  int bp_n = 0, wp_n = 0;
  for (int i = 0; i < GUEST_HW_SLOTS; i++) {
    if (cfg->slot[i].kind == 1) bp_n++;
    else if (cfg->slot[i].kind == 2 || cfg->slot[i].kind == 3) wp_n++;
  }
  struct user_hwdebug_state zero;
  memset(&zero, 0, sizeof zero);
  if ((mask & 1) != 0 && bp_n > 0 && guest_set_arm64_hw_state(pid, NT_ARM_HW_BREAK, &zero, bp_n) != 0) return -1;
  if ((mask & 2) != 0 && wp_n > 0 && guest_set_arm64_hw_state(pid, NT_ARM_HW_WATCH, &zero, wp_n) != 0) return -1;
  return 0;
}

static inline int guest_read_and_clear_hw_status(int pid, const hw_config *cfg, uint64_t pc,
                                                 uint64_t *status_out) {
  *status_out = 0;
  if (cfg->count == 0) return 0;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) != 0) return 0;
  if (si.si_code != 4 /* TRAP_HWBKPT */) return 0;
  uint64_t addr = (uint64_t)(uintptr_t)si.si_addr;
  uint64_t mask = 0;
  /* Pass 1: exact match on execute PC/address or inside a watched [addr, addr + len) window. */
  for (int i = 0; i < GUEST_HW_SLOTS; i++) {
    const hw_slot *slot = &cfg->slot[i];
    if (slot->kind == 1) {
      if (addr == slot->addr && pc == slot->addr) mask |= (uint64_t)1 << i;
    } else if (slot->kind == 2 || slot->kind == 3) {
      if (addr >= slot->addr && addr < slot->addr + (uint64_t)slot->len) mask |= (uint64_t)1 << i;
    }
  }
  /* Pass 2: on AArch64, a wide load/store (e.g. 8-byte `str x` or 16-byte `stp`) overlapping a
   * watched range reports FAR_EL1 (`si_addr`) at the lowest accessed address, which can sit
   * below `slot->addr` (or elsewhere in the same 8-byte watchpoint granule). Attribute such
   * TRAP_HWBKPT stops to the overlapping watchpoint(s) instead of misclassifying as a trap. */
  if (mask == 0) {
    uint64_t best_dist = UINT64_MAX;
    for (int i = 0; i < GUEST_HW_SLOTS; i++) {
      const hw_slot *slot = &cfg->slot[i];
      if (slot->kind != 2 && slot->kind != 3) continue;
      int same_granule = (addr & ~(uint64_t)7) == (slot->addr & ~(uint64_t)7);
      int below_overlap = slot->addr >= addr && (slot->addr - addr) < 64;
      if (!same_granule && !below_overlap) continue;
      uint64_t dist = slot->addr >= addr ? (slot->addr - addr) : (addr - slot->addr);
      if (dist < best_dist) {
        best_dist = dist;
        mask = (uint64_t)1 << i;
      } else if (dist == best_dist) {
        mask |= (uint64_t)1 << i;
      }
    }
  }
  /* Pass 3: guaranteed fallback so a kernel-confirmed TRAP_HWBKPT never becomes OUT_TRAP. */
  if (mask == 0) {
    int best_slot = -1;
    uint64_t best_dist = UINT64_MAX;
    for (int i = 0; i < GUEST_HW_SLOTS; i++) {
      const hw_slot *slot = &cfg->slot[i];
      if (slot->kind != 2 && slot->kind != 3) continue;
      uint64_t dist = slot->addr >= addr ? (slot->addr - addr) : (addr - slot->addr);
      if (dist < best_dist) {
        best_dist = dist;
        best_slot = i;
      }
    }
    if (best_slot >= 0) {
      mask = (uint64_t)1 << best_slot;
    } else {
      for (int i = 0; i < GUEST_HW_SLOTS; i++) {
        if (cfg->slot[i].kind == 1 && (addr == cfg->slot[i].addr || pc == cfg->slot[i].addr)) {
          mask |= (uint64_t)1 << i;
        }
      }
    }
  }
  *status_out = mask;
  return mask != 0;
}

static inline int guest_hw_status_has_hit(uint64_t status) { return (status & 0xFu) != 0; }
static inline int guest_hw_slot_hit(uint64_t status, int i) { return (status & ((uint64_t)1 << i)) != 0; }

/* On AArch64 both hardware breakpoints and watchpoints trap before the instruction executes. */
static inline int guest_hw_is_before_execute(uint64_t status, int any_execute) {
  (void)status;
  (void)any_execute;
  return 1;
}

static inline void guest_resume_after_hw_bp(int pid, guest_regs_t *regs) {
  (void)pid;
  (void)regs;
}

#endif /* ZEROLANG_GUEST_ARCH_ARM64_H */
