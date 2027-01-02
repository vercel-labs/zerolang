/*
 * Linux x86-64 architecture descriptor for guest-exec.
 *
 * Provides the target ELF machine, seccomp audit arch, register layout, entry stubs,
 * trap classification, and DR0-DR3/DR6/DR7 hardware debug register routines.
 */
#ifndef ZEROLANG_GUEST_ARCH_X64_H
#define ZEROLANG_GUEST_ARCH_X64_H

#define GUEST_ARCH_NAME "linux-x86_64"
#define GUEST_ELF_MACHINE 62
#define GUEST_AUDIT_ARCH AUDIT_ARCH_X86_64
#define GUEST_PAGE_BYTES ((uint64_t)4096)
#define GUEST_NGREGS 16
#define GUEST_REG_SP_INDEX 15
#define GUEST_NSTEP_FIELDS 11
#define GUEST_HW_SLOTS 4
#define GUEST_HW_NEEDS_STEP_REARM 0
#define GUEST_SUPPORTS_ENTRY_REGS 1
#define GUEST_ENTRY_REG_COUNT 9

typedef struct user_regs_struct guest_regs_t;

/* ucontext register order on x86-64: r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp. */
static const char *const REG_NAMES[GUEST_NGREGS] = {"r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
                                                    "rdi", "rsi", "rbp", "rbx", "rdx", "rax", "rcx", "rsp"};

static const char *const STEP_NAMES[GUEST_NSTEP_FIELDS] = {"offset", "rax",  "rdi", "rsi", "rcx", "rdx",
                                                           "r8",     "r9",   "r10", "r11", "rflags"};

/* ---- guest entry ----------------------------------------------------- */

/*
 * Set the leaf ABI registers, then call the guest. Two traps bracket the guest: the one
 * before the call tells the helper the guest is about to start, and the one after the
 * call tells it the guest returned. They are named labels, so the parent knows both
 * addresses without the child writing anything after the shared page goes read-only.
 *
 * Every address here is RIP-relative, so nothing depends on a register the guest might
 * clobber; the volatile registers are zeroed first, so a trace of the same bytes on the
 * same input is identical every run.
 */
static void *g_entry_code __attribute__((used));
static void *g_entry_stack __attribute__((used));

/*
 * The leaf's entry registers, in the order GUEST_ENTRY_REG_NAMES names them. The child
 * fills the table before it calls: rdi is the input buffer, rsi its length, and the rest
 * zero, so an unmodified run sets exactly the registers it always did. A caller that names
 * registers with `--regs` writes the same table, which is the only supported way to enter a
 * routine whose ABI is not the one-buffer leaf ABI.
 */
static const char *const GUEST_ENTRY_REG_NAMES[GUEST_ENTRY_REG_COUNT] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax", "r10", "r11"};
static uint64_t g_entry_regs[GUEST_ENTRY_REG_COUNT] __attribute__((used));

/*
 * The leaf's vector registers. A catalog routine may take a float or a four-float vector in
 * an xmm register, so `--vecs` fills this table and the stub loads it before the call; the
 * stub stores the same registers back after the call, and the parent reads them, which is
 * how a vector return reaches the caller. The table is 16 bytes per register in the order
 * xmm0 to xmm15, low lane first.
 */
#define GUEST_ENTRY_VEC_COUNT 16
static uint8_t g_entry_vecs[GUEST_ENTRY_VEC_COUNT][16] __attribute__((used)) __attribute__((aligned(16)));
static uint8_t g_ret_vecs[GUEST_ENTRY_VEC_COUNT][16] __attribute__((used)) __attribute__((aligned(16)));
static int g_entry_vecs_given __attribute__((used));
/* Set when the parent asked for the registers after the call. Kept apart from the flag that
 * loads them, so a readback alone reports what the guest left there rather than a table the
 * stub never wrote. */
static int g_store_vecs __attribute__((used));
/* Opt-in foreign ABI entry state (all zero / -1 for default .hex leaf runs). */
static uint64_t g_foreign_rbx __attribute__((used));
static int g_foreign_load_rbx __attribute__((used));
static int g_foreign_zero_xmm15 __attribute__((used));
static int64_t g_foreign_ret_stack_off __attribute__((used)) = -1;

extern char guest_stub_entry[];
extern char guest_trap_after_setup[];
extern char guest_trap_on_return[];
extern char guest_elf_entry[];
extern char guest_elf_trap[];

__asm__(".text\n"
        ".globl guest_stub_entry\n"
        "guest_stub_entry:\n"
        "  movq g_entry_regs+0(%rip), %rdi\n"
        "  movq g_entry_regs+8(%rip), %rsi\n"
        "  movq g_entry_regs+16(%rip), %rdx\n"
        "  movq g_entry_regs+24(%rip), %rcx\n"
        "  movq g_entry_regs+32(%rip), %r8\n"
        "  movq g_entry_regs+40(%rip), %r9\n"
        "  movq g_entry_regs+48(%rip), %rax\n"
        "  movq g_entry_regs+56(%rip), %r10\n"
        "  movq g_entry_regs+64(%rip), %r11\n"
        "  cmpl $0, g_entry_vecs_given(%rip)\n"
        "  je 1f\n"
        "  movdqu g_entry_vecs+0(%rip), %xmm0\n"
        "  movdqu g_entry_vecs+16(%rip), %xmm1\n"
        "  movdqu g_entry_vecs+32(%rip), %xmm2\n"
        "  movdqu g_entry_vecs+48(%rip), %xmm3\n"
        "  movdqu g_entry_vecs+64(%rip), %xmm4\n"
        "  movdqu g_entry_vecs+80(%rip), %xmm5\n"
        "  movdqu g_entry_vecs+96(%rip), %xmm6\n"
        "  movdqu g_entry_vecs+112(%rip), %xmm7\n"
        "  movdqu g_entry_vecs+128(%rip), %xmm8\n"
        "  movdqu g_entry_vecs+144(%rip), %xmm9\n"
        "  movdqu g_entry_vecs+160(%rip), %xmm10\n"
        "  movdqu g_entry_vecs+176(%rip), %xmm11\n"
        "  movdqu g_entry_vecs+192(%rip), %xmm12\n"
        "  movdqu g_entry_vecs+208(%rip), %xmm13\n"
        "  movdqu g_entry_vecs+224(%rip), %xmm14\n"
        "  movdqu g_entry_vecs+240(%rip), %xmm15\n"
        "1:\n"
        "  cmpl $0, g_foreign_load_rbx(%rip)\n"
        "  je 3f\n"
        "  movq g_foreign_rbx(%rip), %rbx\n"
        "3:\n"
        "  cmpl $0, g_foreign_zero_xmm15(%rip)\n"
        "  je 4f\n"
        "  pxor %xmm15, %xmm15\n"
        "4:\n"
        "  movq g_entry_stack(%rip), %rsp\n"
        ".globl guest_trap_after_setup\n"
        "guest_trap_after_setup:\n"
        "  int3\n"
        "  callq *g_entry_code(%rip)\n"
        "  cmpq $0, g_foreign_ret_stack_off(%rip)\n"
        "  jl 5f\n"
        "  movq g_foreign_ret_stack_off(%rip), %r10\n"
        "  movq (%rsp, %r10, 1), %rax\n"
        "5:\n"
        "  cmpl $0, g_store_vecs(%rip)\n"
        "  je 2f\n"
        "  movdqu %xmm0, g_ret_vecs+0(%rip)\n"
        "  movdqu %xmm1, g_ret_vecs+16(%rip)\n"
        "  movdqu %xmm2, g_ret_vecs+32(%rip)\n"
        "  movdqu %xmm3, g_ret_vecs+48(%rip)\n"
        "  movdqu %xmm4, g_ret_vecs+64(%rip)\n"
        "  movdqu %xmm5, g_ret_vecs+80(%rip)\n"
        "  movdqu %xmm6, g_ret_vecs+96(%rip)\n"
        "  movdqu %xmm7, g_ret_vecs+112(%rip)\n"
        "  movdqu %xmm8, g_ret_vecs+128(%rip)\n"
        "  movdqu %xmm9, g_ret_vecs+144(%rip)\n"
        "  movdqu %xmm10, g_ret_vecs+160(%rip)\n"
        "  movdqu %xmm11, g_ret_vecs+176(%rip)\n"
        "  movdqu %xmm12, g_ret_vecs+192(%rip)\n"
        "  movdqu %xmm13, g_ret_vecs+208(%rip)\n"
        "  movdqu %xmm14, g_ret_vecs+224(%rip)\n"
        "  movdqu %xmm15, g_ret_vecs+240(%rip)\n"
        "2:\n"
        ".globl guest_trap_on_return\n"
        "guest_trap_on_return:\n"
        "  int3\n"
        "  movl $231, %eax\n"
        "  xorl %edi, %edi\n"
        "  syscall\n"
        "  ud2\n");

static void __attribute__((noreturn)) enter_guest(void) {
  void (*stub)(void) = (void (*)(void))(uintptr_t)guest_stub_entry;
  stub();
  __builtin_unreachable();
}

/* A whole program is entered, not called: the stack it was given is the one the kernel
 * would have built, and the jump goes to the address the image names. The trap before the
 * jump is the same marker the leaf stub raises, so the parent learns the guest started
 * without the child writing anything after the shared page goes read-only. RDX is zeroed
 * because the ABI gives it to the dynamic loader as the address of a finalizer, and this
 * program has no loader. */
static uint64_t g_elf_rip __attribute__((used));
static uint64_t g_elf_rsp __attribute__((used));

__asm__(".text\n"
        ".globl guest_elf_entry\n"
        "guest_elf_entry:\n"
        "  movq g_elf_rsp(%rip), %rsp\n"
        "  movq g_elf_rip(%rip), %rax\n"
        "  xorl %edx, %edx\n"
        ".globl guest_elf_trap\n"
        "guest_elf_trap:\n"
        "  int3\n"
        "  jmpq *%rax\n");

static void __attribute__((noreturn)) enter_program(uint64_t entry, uint64_t rsp) {
  g_elf_rip = entry;
  g_elf_rsp = rsp;
  void (*stub)(void) = (void (*)(void))(uintptr_t)guest_elf_entry;
  stub();
  __builtin_unreachable();
}

/* ---- register access ------------------------------------------------- */

static inline int guest_get_regs(int pid, guest_regs_t *regs) {
  return ptrace(PTRACE_GETREGS, pid, NULL, regs) == 0 ? 0 : -1;
}

static inline int guest_set_regs(int pid, const guest_regs_t *regs) {
  return ptrace(PTRACE_SETREGS, pid, NULL, regs) == 0 ? 0 : -1;
}

/* Sets one of the entry registers the caller may name, by the order the register table uses. */
static inline int guest_set_entry_reg(guest_regs_t *r, int slot, uint64_t value) {
  switch (slot) {
    case 0: r->rdi = value; break;
    case 1: r->rsi = value; break;
    case 2: r->rdx = value; break;
    case 3: r->rcx = value; break;
    case 4: r->r8 = value; break;
    case 5: r->r9 = value; break;
    case 6: r->rax = value; break;
    case 7: r->r10 = value; break;
    case 8: r->r11 = value; break;
    default: return -1;
  }
  return 0;
}
static inline void guest_set_sp(guest_regs_t *r, uint64_t value) { r->rsp = value; }
static inline void guest_set_pc(guest_regs_t *r, uint64_t value) { r->rip = value; }

static inline uint64_t guest_reg_pc(const guest_regs_t *r) { return (uint64_t)r->rip; }
static inline uint64_t guest_reg_sp(const guest_regs_t *r) { return (uint64_t)r->rsp; }
/* The number of the syscall the guest is in, or was refused: the register the calling
 * convention passes it in, which a SIGSYS stop leaves intact for the supervisor. */
static inline uint64_t guest_reg_syscall_nr(const guest_regs_t *r) { return (uint64_t)r->orig_rax; }

static inline uint64_t guest_reg_ret(const guest_regs_t *r) { return (uint64_t)r->rax; }

static inline void guest_regs_from_ptrace(const guest_regs_t *r, uint64_t out[GUEST_NGREGS]) {
  uint64_t v[GUEST_NGREGS] = {(uint64_t)r->r8,  (uint64_t)r->r9,  (uint64_t)r->r10, (uint64_t)r->r11,
                              (uint64_t)r->r12, (uint64_t)r->r13, (uint64_t)r->r14, (uint64_t)r->r15,
                              (uint64_t)r->rdi, (uint64_t)r->rsi, (uint64_t)r->rbp, (uint64_t)r->rbx,
                              (uint64_t)r->rdx, (uint64_t)r->rax, (uint64_t)r->rcx, (uint64_t)r->rsp};
  memcpy(out, v, sizeof v);
}

static inline void guest_trace_step_from_regs(const guest_regs_t *r, uint64_t offset,
                                              uint64_t out[GUEST_NSTEP_FIELDS]) {
  uint64_t step[GUEST_NSTEP_FIELDS] = {offset,          (uint64_t)r->rax,    (uint64_t)r->rdi,
                                       (uint64_t)r->rsi, (uint64_t)r->rcx,    (uint64_t)r->rdx,
                                       (uint64_t)r->r8,  (uint64_t)r->r9,     (uint64_t)r->r10,
                                       (uint64_t)r->r11, (uint64_t)r->eflags};
  memcpy(out, step, sizeof step);
}

/* ---- trap classification --------------------------------------------- */

static inline uint64_t guest_stub_after_trap(const void *label) {
  return (uint64_t)(uintptr_t)label + 1;
}

static inline int guest_is_stub_trap(uint64_t pc, const void *label) {
  return pc - 1 == (uint64_t)(uintptr_t)label;
}

static inline int guest_advance_past_stub_trap(int pid, guest_regs_t *regs) {
  (void)pid;
  (void)regs;
  return 0;
}

/* A legacy or REX prefix. The CPU ignores all of them in front of a breakpoint opcode: the
 * trap happens, and RIP still lands past the whole instruction. */
static inline int guest_is_prefix(uint8_t b) {
  switch (b) {
    case 0x26: /* es */
    case 0x2E: /* cs */
    case 0x36: /* ss */
    case 0x3E: /* ds */
    case 0x64: /* fs */
    case 0x65: /* gs */
    case 0x66: /* operand size */
    case 0x67: /* address size */
    case 0xF0: /* lock */
    case 0xF2: /* repne */
    case 0xF3: /* rep */
      return 1;
    default:
      return b >= 0x40 && b <= 0x4F; /* REX */
  }
}

/* Whether a SIGTRAP stop at `rip` came from a trap the guest executed at `prev_rip`, the
 * address the previous stop resumed from. Only three encodings raise a trap, and each
 * leaves RIP just past itself: int3 (0xCC, one byte), int $3 (0xCD 0x03, two bytes), and
 * icebp (0xF1, one byte). */
static inline int guest_trap_at(const uint8_t *code, uint64_t code_len, uint64_t base, uint64_t prev_rip,
                                uint64_t rip) {
  if (prev_rip < base || prev_rip - base >= code_len) return 0;
  uint64_t off = prev_rip - base;
  uint64_t end = off + 15 < code_len ? off + 15 : code_len;
  while (off < end && guest_is_prefix(code[off])) off++;
  if (off >= code_len) return 0;
  if (code[off] == 0xCC || code[off] == 0xF1) return rip == base + off + 1;
  if (code[off] == 0xCD && off + 1 < code_len && code[off + 1] == 0x03) return rip == base + off + 2;
  return 0;
}

static inline void guest_adjust_trap_pc(const uint8_t *code, uint64_t code_len, uint64_t base,
                                        uint64_t pc, uint64_t *fault_pc, int *offset_known) {
  if (pc - 1 >= base && pc - 1 < base + code_len && code[pc - 1 - base] == 0xCC) {
    *fault_pc = pc - 1; /* int3 is one byte long */
    *offset_known = 1;
  }
}

/* Whether the current SIGTRAP stop came from an x86-64 software breakpoint (`int3`, which
 * Linux delivers with `SI_KERNEL = 0x80`), as opposed to a single-step stop (`TRAP_TRACE = 2`,
 * or `TRAP_BRKPT = 1` when stepping across `syscall` or signal-handler entry). */
static inline int guest_is_brkpt_stop(int pid) {
  siginfo_t si;
  memset(&si, 0, sizeof si);
  if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) != 0) return 0;
  return si.si_code == SI_KERNEL;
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

static inline int guest_poke_user(int pid, size_t offset, uint64_t value) {
  return ptrace(PTRACE_POKEUSER, pid, (void *)(uintptr_t)offset, (void *)(uintptr_t)value);
}

static inline int guest_peek_user(int pid, size_t offset, uint64_t *value) {
  errno = 0;
  long got = ptrace(PTRACE_PEEKUSER, pid, (void *)(uintptr_t)offset, NULL);
  if (got == -1 && errno != 0) return -1;
  *value = (uint64_t)got;
  return 0;
}

/* DR7: the local enable bit and the length/read-write encoding for each armed slot. */
static inline uint64_t guest_dr7_for(const hw_config *cfg) {
  uint64_t dr7 = 0;
  for (int i = 0; i < GUEST_HW_SLOTS; i++) {
    const hw_slot *slot = &cfg->slot[i];
    if (slot->kind == 0) continue;
    uint64_t rw = slot->kind == 1 ? 0 : (slot->kind == 2 ? 1 : 3);
    uint64_t len = slot->len == 1 ? 0 : (slot->len == 2 ? 1 : (slot->len == 8 ? 2 : 3));
    dr7 |= (uint64_t)1 << (2 * i);
    dr7 |= rw << (16 + 4 * i);
    dr7 |= len << (18 + 4 * i);
  }
  return dr7;
}

static inline int guest_arm_debug_regs(int pid, const hw_config *cfg, int *armed) {
  *armed = 0;
  for (int i = 0; i < GUEST_HW_SLOTS; i++) {
    size_t offset = offsetof(struct user, u_debugreg[0]) + (size_t)i * 8;
    if (guest_poke_user(pid, offset, cfg->slot[i].addr) != 0) return -1;
    if (cfg->slot[i].kind != 0) (*armed)++;
  }
  if (guest_poke_user(pid, offsetof(struct user, u_debugreg[7]), guest_dr7_for(cfg)) != 0) return -1;
  return 0;
}

static inline int guest_disarm_debug_regs(int pid, const hw_config *cfg, int mask) {
  (void)pid;
  (void)cfg;
  (void)mask;
  return 0;
}

static inline int guest_read_and_clear_hw_status(int pid, const hw_config *cfg, uint64_t pc,
                                                 uint64_t *status_out) {
  (void)cfg;
  (void)pc;
  uint64_t dr6 = 0;
  if (guest_peek_user(pid, offsetof(struct user, u_debugreg[6]), &dr6) != 0) return 0;
  (void)guest_poke_user(pid, offsetof(struct user, u_debugreg[6]), 0);
  *status_out = dr6;
  return 1;
}

static inline int guest_hw_status_has_hit(uint64_t status) { return (status & 0xFu) != 0; }
static inline int guest_hw_slot_hit(uint64_t status, int i) { return (status & ((uint64_t)1 << i)) != 0; }
static inline int guest_hw_is_before_execute(uint64_t status, int any_execute) {
  return any_execute && (status & 0x4000u) == 0;
}

/* An execute breakpoint stopped the guest before this instruction ran, so RF goes into
 * the resume state to let it run once without the same fault. */
static inline void guest_resume_after_hw_bp(int pid, guest_regs_t *regs) {
  regs->eflags |= 0x10000u;
  guest_set_regs(pid, regs);
}

#endif /* ZEROLANG_GUEST_ARCH_X64_H */
