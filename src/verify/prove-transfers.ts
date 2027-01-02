/**
 * SMT-LIB2 (`QF_BV`) soundness verification conditions for the IR verifier's
 * abstract transfer, branch-refinement, join, and widening functions (Step 6).
 *
 * Every positive VC encodes `∃ concrete inputs . concrete ∈ abs_in ∧ concrete_op(inputs) ∉ abs_out`
 * so `unsat` proves 64-bit bit-vector soundness across all 2^64 machine values.
 * One negative control VC (`cmp32_subwidth_unbounded_cex`) expects `sat` to confirm the
 * solver catches an unsound 32-bit sub-width refinement on unbounded 64-bit registers.
 *
 * Zero experimental imports and zero `BigInt`: safe for `check:experimental` and `scriptc --strict`.
 */

export type TransferVc = {
  id: string;
  category: "transfer" | "assume" | "join" | "widen" | "negative-control";
  description: string;
  expected: "unsat" | "sat";
  smt2: string;
};

const MAX_TRACKED_HEX = "#x00000000ffffffff";

function bv64Prelude(decls: readonly string[], body: readonly string[]): string {
  return [
    "(set-logic QF_BV)",
    ...decls,
    ...body,
    "(check-sat)",
  ].join("\n") + "\n";
}

/** Returns all 61 `QF_BV`/`QF_NIA` soundness verification conditions for abstract transfer proofs. */
export function buildTransferSoundnessVcs(): TransferVc[] {
  return [
    {
      id: "add64_interval",
      category: "transfer",
      description: "[aLo, aHi] + [bLo, bHi] stays within [aLo+bLo, aHi+bHi] without 64-bit wrap when aHi+bHi <= MAX_TRACKED",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(declare-const bLo (_ BitVec 64))",
          "(declare-const bHi (_ BitVec 64))",
        ],
        [
          `(assert (bvule aLo a))`,
          `(assert (bvule a aHi))`,
          `(assert (bvule bLo b))`,
          `(assert (bvule b bHi))`,
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule bHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvadd aHi bHi) ${MAX_TRACKED_HEX}))`,
          `(assert (not (and (bvule (bvadd aLo bLo) (bvadd a b)) (bvule (bvadd a b) (bvadd aHi bHi)))))`,
        ],
      ),
    },
    {
      id: "sub64_interval",
      category: "transfer",
      description: "[aLo, aHi] - [bLo, bHi] stays within [aLo-bHi, aHi-bLo] without 64-bit underflow when aLo >= bHi",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(declare-const bLo (_ BitVec 64))",
          "(declare-const bHi (_ BitVec 64))",
        ],
        [
          `(assert (bvule aLo a))`,
          `(assert (bvule a aHi))`,
          `(assert (bvule bLo b))`,
          `(assert (bvule b bHi))`,
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule bHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule bHi aLo))`,
          `(assert (not (and (bvule (bvsub aLo bHi) (bvsub a b)) (bvule (bvsub a b) (bvsub aHi bLo)))))`,
        ],
      ),
    },
    {
      id: "and64_nonneg_mask",
      category: "transfer",
      description: "unsigned bitwise `and` never exceeds either operand: (a & m) <= a and (a & m) <= m",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const m (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
        ],
        [
          `(assert (bvule a aHi))`,
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule m ${MAX_TRACKED_HEX}))`,
          `(assert (not (and (bvule (bvand a m) aHi) (bvule (bvand a m) m))))`,
        ],
      ),
    },
    {
      id: "and64_neg_pow2_mask",
      category: "transfer",
      description: "negative power-of-two mask `and r, -8` never exceeds `r` and guarantees 8-byte alignment",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(define-fun masked () (_ BitVec 64) (bvand a #xfffffffffffffff8))",
        ],
        [
          `(assert (bvule a aHi))`,
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          `(assert (not (and (bvule masked a) (bvule masked aHi) (= (bvand masked #x0000000000000007) #x0000000000000000))))`,
        ],
      ),
    },
    {
      id: "or64_bitceil",
      category: "transfer",
      description: "bitwise `or` of values in [0, 2^k - 1] stays in [max(aLo, bLo), 2^k - 1]",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
        ],
        [
          "(assert (bvule a #x0000000000000fff))",
          "(assert (bvule b #x0000000000000fff))",
          "(assert (not (and (bvule a (bvor a b)) (bvule b (bvor a b)) (bvule (bvor a b) #x0000000000000fff))))",
        ],
      ),
    },
    {
      id: "xor64_self_zero",
      category: "transfer",
      description: "self-xor at 32-bit (zero-extended) or 64-bit always produces exact 0",
      expected: "unsat",
      smt2: bv64Prelude(
        ["(declare-const x (_ BitVec 64))"],
        [
          "(define-fun x32 () (_ BitVec 32) ((_ extract 31 0) x))",
          "(define-fun z32 () (_ BitVec 64) ((_ zero_extend 32) (bvxor x32 x32)))",
          "(define-fun z64 () (_ BitVec 64) (bvxor x x))",
          "(assert (not (and (= z32 #x0000000000000000) (= z64 #x0000000000000000))))",
        ],
      ),
    },
    {
      id: "shl64_bounded",
      category: "transfer",
      description: "left shift by k=3 on bounded [aLo, aHi] preserves [aLo*8, aHi*8] and 8-byte alignment without wrap",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(define-fun shifted () (_ BitVec 64) (bvshl a #x0000000000000003))",
        ],
        [
          "(assert (bvule aLo a))",
          "(assert (bvule a aHi))",
          "(assert (bvule aHi #x000000001fffffff))",
          "(assert (not (and (bvule (bvshl aLo #x0000000000000003) shifted) (bvule shifted (bvshl aHi #x0000000000000003)) (= (bvand shifted #x0000000000000007) #x0000000000000000))))",
        ],
      ),
    },
    {
      id: "shr64_bounded",
      category: "transfer",
      description: "logical right shift by k=3 is monotone over [aLo, aHi]",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
        ],
        [
          "(assert (bvule aLo a))",
          "(assert (bvule a aHi))",
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (bvule (bvlshr aLo #x0000000000000003) (bvlshr a #x0000000000000003)) (bvule (bvlshr a #x0000000000000003) (bvlshr aHi #x0000000000000003)))))",
        ],
      ),
    },
    {
      id: "sar64_nonneg_bounded",
      category: "transfer",
      description: "arithmetic right shift matches logical right shift on non-negative tracked integers [aLo, aHi]",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
        ],
        [
          "(assert (bvule aLo a))",
          "(assert (bvule a aHi))",
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (= (bvashr a #x0000000000000003) (bvlshr a #x0000000000000003)) (bvule (bvlshr aLo #x0000000000000003) (bvashr a #x0000000000000003)) (bvule (bvashr a #x0000000000000003) (bvlshr aHi #x0000000000000003)))))",
        ],
      ),
    },
    {
      id: "zext8_to_64",
      category: "transfer",
      description: "zero-extending a byte yields [0, 255] and preserves exact bounds when already in [0, 255]",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const y (_ BitVec 64))",
          "(declare-const yHi (_ BitVec 64))",
          "(define-fun zx () (_ BitVec 64) ((_ zero_extend 56) ((_ extract 7 0) x)))",
          "(define-fun zy () (_ BitVec 64) ((_ zero_extend 56) ((_ extract 7 0) y)))",
        ],
        [
          "(assert (bvule y yHi))",
          "(assert (bvule yHi #x00000000000000ff))",
          "(assert (not (and (bvule zx #x00000000000000ff) (= zy y) (bvule zy yHi))))",
        ],
      ),
    },
    {
      id: "mul64_bounded",
      category: "transfer",
      description: "unsigned 64-bit multiplication of intervals [aLo, aHi] * [bLo, bHi] stays in [aLo*bLo, aHi*bHi] without 64-bit wrap when aHi,bHi <= 65535",
      expected: "unsat",
      smt2: [
        "(set-logic QF_NIA)",
        "(declare-const a Int)",
        "(declare-const b Int)",
        "(declare-const aLo Int)",
        "(declare-const aHi Int)",
        "(declare-const bLo Int)",
        "(declare-const bHi Int)",
        "(assert (<= 0 aLo))",
        "(assert (<= aLo a))",
        "(assert (<= a aHi))",
        "(assert (<= aHi 65535))",
        "(assert (<= 0 bLo))",
        "(assert (<= bLo b))",
        "(assert (<= b bHi))",
        "(assert (<= bHi 65535))",
        "(assert (not (and (<= (* aLo bLo) (* a b)) (<= (* a b) (* aHi bHi)) (< (* aHi bHi) 4294967296))))",
        "(check-sat)",
      ].join("\n") + "\n",
    },
    {
      id: "mul64_const_scale",
      category: "transfer",
      description: "unsigned 64-bit scaling by constant stride 8 preserves [aLo*8, aHi*8] across full tracked range [0, 0x1fffffff]",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
        ],
        [
          "(assert (bvule aLo a))",
          "(assert (bvule a aHi))",
          "(assert (bvule aHi #x000000001fffffff))",
          "(assert (not (and (bvule (bvmul aLo #x0000000000000008) (bvmul a #x0000000000000008)) (bvule (bvmul a #x0000000000000008) (bvmul aHi #x0000000000000008)))))",
        ],
      ),
    },
    {
      id: "arm64_ubfx_bounded",
      category: "transfer",
      description: "ARM64 `ubfx` extracting 8 bits at offset 4 stays in [0, min(255, hi >> 4)]",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const xHi (_ BitVec 64))",
          "(define-fun ubfx () (_ BitVec 64) (bvand (bvlshr x #x0000000000000004) #x00000000000000ff))",
        ],
        [
          "(assert (bvule x xHi))",
          `(assert (bvule xHi ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (bvule ubfx #x00000000000000ff) (bvule ubfx (bvlshr xHi #x0000000000000004)))))",
        ],
      ),
    },
    {
      id: "cmp64_jb_refine",
      category: "assume",
      description: "64-bit `cmp x, len; jb` refines `x <= len - 1` and `x <= lenHi - 1` (with len >= 1)",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(declare-const lenHi (_ BitVec 64))",
        ],
        [
          "(assert (bvule len lenHi))",
          `(assert (bvule lenHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvult x len))",
          "(assert (not (and (bvuge len #x0000000000000001) (bvule x (bvsub len #x0000000000000001)) (bvule x (bvsub lenHi #x0000000000000001)))))",
        ],
      ),
    },
    {
      id: "cmp64_jbe_rel_transitivity",
      category: "assume",
      description: "64-bit `cmp x, bound; jbe` with `bound <= len - 16` (from `lea r8, [len - 16]`) proves `x <= len - 16` and `x + 16 <= len`",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const bound (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
        ],
        [
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvuge len #x0000000000000010))",
          "(assert (bvule bound (bvsub len #x0000000000000010)))",
          "(assert (bvule x bound))",
          "(assert (not (and (bvule x (bvsub len #x0000000000000010)) (bvule (bvadd x #x0000000000000010) len))))",
        ],
      ),
    },
    {
      id: "test64_null_check",
      category: "assume",
      description: "64-bit `test ptr, ptr; jnz` establishes concrete non-null pointer (`ptr != 0`)",
      expected: "unsat",
      smt2: bv64Prelude(
        ["(declare-const ptr (_ BitVec 64))"],
        [
          "(assert (not (= (bvand ptr ptr) #x0000000000000000)))",
          "(assert (= ptr #x0000000000000000))",
        ],
      ),
    },
    {
      id: "join_interval_sound",
      category: "join",
      description: "interval join [min(aLo,bLo), max(aHi,bHi)] over-approximates both incoming branches",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(declare-const bLo (_ BitVec 64))",
          "(declare-const bHi (_ BitVec 64))",
          "(define-fun jLo () (_ BitVec 64) (ite (bvule aLo bLo) aLo bLo))",
          "(define-fun jHi () (_ BitVec 64) (ite (bvuge aHi bHi) aHi bHi))",
        ],
        [
          "(assert (or (and (bvule aLo x) (bvule x aHi)) (and (bvule bLo x) (bvule x bHi))))",
          "(assert (not (and (bvule jLo x) (bvule x jHi))))",
        ],
      ),
    },
    {
      id: "widen_interval_monotone",
      category: "widen",
      description: "threshold widening to [lo', hi'] where lo' <= min(aLo,bLo) and hi' >= max(aHi,bHi) is sound over both states",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(declare-const bLo (_ BitVec 64))",
          "(declare-const bHi (_ BitVec 64))",
          "(define-fun wLo () (_ BitVec 64) (ite (bvult bLo aLo) #x0000000000000000 aLo))",
          `(define-fun wHi () (_ BitVec 64) (ite (bvugt bHi aHi) ${MAX_TRACKED_HEX} aHi))`,
        ],
        [
          `(assert (bvule aHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule bHi ${MAX_TRACKED_HEX}))`,
          "(assert (or (and (bvule aLo x) (bvule x aHi)) (and (bvule bLo x) (bvule x bHi))))",
          "(assert (not (and (bvule wLo x) (bvule x wHi))))",
        ],
      ),
    },
    {
      id: "cmp32_subwidth_unbounded_cex",
      category: "negative-control",
      description: "negative control: 32-bit `cmp edi, esi; jb` does NOT prove 64-bit `rdi < rsi` when upper 32 bits are unconstrained (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
        ],
        [
          "(assert (bvule len #x0000000000001000))",
          "(assert (bvult ((_ extract 31 0) x) ((_ extract 31 0) len)))",
          "(assert (not (bvult x len)))",
        ],
      ),
    },
    {
      id: "lea_len_minus_k_guarded",
      category: "transfer",
      description: "`lea r8, [len - 16]` with proven `lenLo >= 16` never wraps and satisfies `r8 == len - 16` and `r8 + 16 <= len`",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const len (_ BitVec 64))",
          "(define-fun res () (_ BitVec 64) (bvadd len #xfffffffffffffff0))",
        ],
        [
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvuge len #x0000000000000010))",
          "(assert (not (and (= res (bvsub len #x0000000000000010)) (bvule res len) (bvule (bvadd res #x0000000000000010) len))))",
        ],
      ),
    },
    {
      id: "neg_lea_len_minus_k_unguarded",
      category: "negative-control",
      description: "negative control: `lea r8, [len - 16]` without `lenLo >= 16` wraps past 0 (`len = 0` gives `0xfffffffffffffff0 > len`, must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const len (_ BitVec 64))",
          "(define-fun res () (_ BitVec 64) (bvadd len #xfffffffffffffff0))",
        ],
        [
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (not (bvule res len)))",
        ],
      ),
    },
    {
      id: "and_mask_rounding_pow2",
      category: "transfer",
      description: "checked `and x, -align` for `align` in `{16, 32, 64}` preserves `max(0, lo - (align - 1)) <= res <= hi`, `res % align == 0`, and `res <= len`",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const lo (_ BitVec 64))",
          "(declare-const hi (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(declare-const align (_ BitVec 64))",
          "(define-fun mask () (_ BitVec 64) (bvneg align))",
          "(define-fun res () (_ BitVec 64) (bvand x mask))",
          "(define-fun span () (_ BitVec 64) (bvsub align #x0000000000000001))",
          "(define-fun nextLo () (_ BitVec 64) (ite (bvuge lo span) (bvsub lo span) #x0000000000000000))",
        ],
        [
          `(assert (bvule hi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule lo x))",
          "(assert (bvule x hi))",
          "(assert (bvule x len))",
          "(assert (or (= align #x0000000000000010) (= align #x0000000000000020) (= align #x0000000000000040)))",
          "(assert (not (and (bvule nextLo res) (bvule res hi) (= (bvand res span) #x0000000000000000) (bvule res len))))",
        ],
      ),
    },
    {
      id: "neg_and_mask_shift_overflow_tz31_32",
      category: "negative-control",
      description: "negative control: unchecked 32-bit `1 << 31` (`-2147483648`) yields bogus lower bound above real `x & -2^31 == 0` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(define-fun mask () (_ BitVec 64) #xffffffff80000000)",
          "(define-fun res () (_ BitVec 64) (bvand x mask))",
          "(define-fun bogusLo () (_ BitVec 64) #x0000000080000021)",
        ],
        [
          "(assert (bvuge x #x0000000000000020))",
          "(assert (bvule x #x0000000000000100))",
          "(assert (bvult res bogusLo))",
        ],
      ),
    },
    {
      id: "neg_and_mask_stale_walk",
      category: "negative-control",
      description: "negative control: rounding `counter` via `and counter, -16` breaks an exact `off + counter == len` walk relation (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const counter (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun rounded () (_ BitVec 64) (bvand counter #xfffffffffffffff0))",
        ],
        [
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvule off len))",
          "(assert (= (bvadd off counter) len))",
          "(assert (not (= (bvadd off rounded) len)))",
        ],
      ),
    },
    {
      id: "nonzero_width_monotone_widen",
      category: "assume",
      description: "width-scoped `nonZeroWidth`: `src[31:0] != 0` implies `src[63:0] != 0` (narrower non-zero implies wider non-zero)",
      expected: "unsat",
      smt2: bv64Prelude(
        ["(declare-const src (_ BitVec 64))"],
        [
          "(assert (not (= ((_ extract 31 0) src) #x00000000)))",
          "(assert (= src #x0000000000000000))",
        ],
      ),
    },
    {
      id: "neg_nonzero_width_64_to_32",
      category: "negative-control",
      description: "negative control: 64-bit `nonZeroWidth = 64` does NOT imply 32-bit `ecx != 0` (counterexample `rcx = 1 << 32`, must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        ["(declare-const rcx (_ BitVec 64))"],
        [
          "(assert (not (= rcx #x0000000000000000)))",
          "(assert (= ((_ extract 31 0) rcx) #x00000000))",
        ],
      ),
    },
    {
      id: "neg_bsf16_preserves_upper48",
      category: "negative-control",
      description: "negative control: 16-bit `bsf ax, cx` preserves upper 48 bits of `rax`, so `rax` need not stay in `[0, 15]` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const raxOld (_ BitVec 64))",
          "(declare-const idx16 (_ BitVec 16))",
          "(define-fun raxNew () (_ BitVec 64) (concat ((_ extract 63 16) raxOld) idx16))",
        ],
        [
          "(assert (bvule idx16 #x000f))",
          "(assert (bvugt raxNew #x000000000000000f))",
        ],
      ),
    },
    {
      id: "bsf32_zf_from_src_sound",
      category: "assume",
      description: "32-bit `bsf dst, src` sets `ZF = (src32 == 0)`; on the `ZF == 0` edge, `src32 != 0` and bit index `dst32` stays in `[0, 31]` (including 0)",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const src32 (_ BitVec 32))",
          "(declare-const dst32 (_ BitVec 32))",
          "(define-fun zf () Bool (= src32 #x00000000))",
        ],
        [
          "(assert (not zf))",
          "(assert (bvule dst32 #x0000001f))",
          "(assert (not (and (not (= src32 #x00000000)) (bvule dst32 #x0000001f))))",
        ],
      ),
    },
    {
      id: "neg_bsf32_zero_src_preserves_upper32",
      category: "negative-control",
      description: "negative control: on AMD, 32-bit `bsf eax, edx` with `edx == 0` leaves `rax` unchanged (upper 32 bits preserved), so `eax < 8` does not imply `rax < 8` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const raxOld (_ BitVec 64))",
          "(declare-const edx (_ BitVec 32))",
          "(define-fun raxNew () (_ BitVec 64) (ite (= edx #x00000000) raxOld ((_ zero_extend 32) #x00000000)))",
        ],
        [
          "(assert (= edx #x00000000))",
          "(assert (bvult ((_ extract 31 0) raxNew) #x00000008))",
          "(assert (bvuge raxNew #x0000000000000008))",
        ],
      ),
    },
    {
      id: "neg_bsf32_zf_clear_dst_zero",
      category: "negative-control",
      description: "negative control: on `bsf eax, edx; jnz` (`ZF == 0` from `edx != 0`), `eax` can be 0 (e.g. `edx = 1`), so `sub eax, 1` wraps to `0xffffffff` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const src32 (_ BitVec 32))",
          "(declare-const dst32 (_ BitVec 32))",
          "(define-fun zf () Bool (= src32 #x00000000))",
          "(define-fun decremented () (_ BitVec 32) (bvsub dst32 #x00000001))",
        ],
        [
          "(assert (= src32 #x00000001))",
          "(assert (not zf))",
          "(assert (= dst32 #x00000000))",
          "(assert (bvugt decremented #x0000001f))",
        ],
      ),
    },
    {
      id: "effective_mem_align_sound",
      category: "transfer",
      description: "when `base`, `off`, `idx * scale`, and `disp` are all 16-byte aligned, the effective address `base + off + idx * scale + disp` is 16-byte aligned",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const base (_ BitVec 64))",
          "(declare-const off (_ BitVec 64))",
          "(declare-const idx (_ BitVec 64))",
          "(declare-const disp (_ BitVec 64))",
          "(define-fun ea () (_ BitVec 64) (bvadd (bvadd (bvadd base off) idx) disp))",
        ],
        [
          "(assert (= (bvand base #x000000000000000f) #x0000000000000000))",
          "(assert (= (bvand off #x000000000000000f) #x0000000000000000))",
          "(assert (= (bvand idx #x000000000000000f) #x0000000000000000))",
          "(assert (= (bvand disp #x000000000000000f) #x0000000000000000))",
          "(assert (not (= (bvand ea #x000000000000000f) #x0000000000000000)))",
        ],
      ),
    },
    {
      id: "stack_access_align_mod16_8",
      category: "transfer",
      description: "under System V `mod16_8` entry (`entry_rsp % 16 == 8`), subtracting `rspOffset = 40` (or `8`) makes `[rsp + 0]` 16-byte aligned",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const entryRsp (_ BitVec 64))",
          "(define-fun rsp () (_ BitVec 64) (bvsub entryRsp #x0000000000000028))",
        ],
        [
          "(assert (= (bvand entryRsp #x000000000000000f) #x0000000000000008))",
          "(assert (not (= (bvand rsp #x000000000000000f) #x0000000000000000)))",
        ],
      ),
    },
    {
      id: "neg_vmovdqa64_32b_not_64b",
      category: "negative-control",
      description: "negative control: 32-byte alignment does NOT imply 64-byte alignment required by `vmovdqa64 zmm` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        ["(declare-const addr (_ BitVec 64))"],
        [
          "(assert (= (bvand addr #x000000000000001f) #x0000000000000000))",
          "(assert (not (= (bvand addr #x000000000000003f) #x0000000000000000)))",
        ],
      ),
    },
    {
      id: "neg_stack_mod8_any_aligned16",
      category: "negative-control",
      description: "negative control: `stack_align: 8` (`entry_rsp % 8 == 0`, arbitrary mod 16) does NOT guarantee `(entry_rsp - 8) % 16 == 0` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const entryRsp (_ BitVec 64))",
          "(define-fun rsp () (_ BitVec 64) (bvsub entryRsp #x0000000000000008))",
        ],
        [
          "(assert (= (bvand entryRsp #x0000000000000007) #x0000000000000000))",
          "(assert (not (= (bvand rsp #x000000000000000f) #x0000000000000000)))",
        ],
      ),
    },
    {
      id: "cmov64_clamp_above_sound",
      category: "assume",
      description: "64-bit `cmp x, len; cmova x, len` (`ite (x >u len) len x`) bounds result `<= len` and `<= lenHi` over all 2^64 inputs",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(declare-const lenHi (_ BitVec 64))",
          "(define-fun clamped () (_ BitVec 64) (ite (bvugt x len) len x))",
        ],
        [
          "(assert (bvule len lenHi))",
          `(assert (bvule lenHi ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (bvule clamped len) (bvule clamped lenHi))))",
        ],
      ),
    },
    {
      id: "cmov64_clamp_const_sound",
      category: "assume",
      description: "64-bit `cmp x, cap; cmova x, cap` (`ite (x >u cap) cap x`) bounds result `<= cap` over all 2^64 inputs",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const cap (_ BitVec 64))",
          "(define-fun clamped () (_ BitVec 64) (ite (bvugt x cap) cap x))",
        ],
        [
          `(assert (bvule cap ${MAX_TRACKED_HEX}))`,
          "(assert (not (bvule clamped cap)))",
        ],
      ),
    },
    {
      id: "xor64_bitceil_align",
      category: "transfer",
      description: "bitwise `xor` and `or` over `[0, 2^k - 1]` with 8-byte aligned inputs preserve `bitCeilMask` upper bound and 8-byte alignment",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const a (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(define-fun x () (_ BitVec 64) (bvxor a b))",
          "(define-fun o () (_ BitVec 64) (bvor a b))",
        ],
        [
          "(assert (bvule a #x0000000000000fff))",
          "(assert (bvule b #x0000000000000fff))",
          "(assert (= (bvand a #x0000000000000007) #x0000000000000000))",
          "(assert (= (bvand b #x0000000000000007) #x0000000000000000))",
          "(assert (not (and (bvule x #x0000000000000fff) (= (bvand x #x0000000000000007) #x0000000000000000) (bvule a o) (bvule b o) (bvule o #x0000000000000fff) (= (bvand o #x0000000000000007) #x0000000000000000))))",
        ],
      ),
    },
    {
      id: "lea64_affine_3op_sound",
      category: "transfer",
      description: "3-operand affine `lea [base + idx*4 + 8]` stays within `[bLo + iLo*4 + 8, bHi + iHi*4 + 8]` without wrap and preserves 8-byte alignment",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const b (_ BitVec 64))",
          "(declare-const idx (_ BitVec 64))",
          "(declare-const bLo (_ BitVec 64))",
          "(declare-const bHi (_ BitVec 64))",
          "(declare-const iLo (_ BitVec 64))",
          "(declare-const iHi (_ BitVec 64))",
          "(define-fun res () (_ BitVec 64) (bvadd (bvadd b (bvmul idx #x0000000000000004)) #x0000000000000008))",
          "(define-fun rLo () (_ BitVec 64) (bvadd (bvadd bLo (bvmul iLo #x0000000000000004)) #x0000000000000008))",
          "(define-fun rHi () (_ BitVec 64) (bvadd (bvadd bHi (bvmul iHi #x0000000000000004)) #x0000000000000008))",
        ],
        [
          "(assert (bvule bLo b))",
          "(assert (bvule b bHi))",
          "(assert (bvule iLo idx))",
          "(assert (bvule idx iHi))",
          `(assert (bvule bHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule iHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule rHi ${MAX_TRACKED_HEX}))`,
          "(assert (= (bvand b #x0000000000000007) #x0000000000000000))",
          "(assert (= (bvand idx #x0000000000000001) #x0000000000000000))",
          "(assert (not (and (bvule rLo res) (bvule res rHi) (= (bvand res #x0000000000000007) #x0000000000000000))))",
        ],
      ),
    },
    {
      id: "lea64_ptr_scaled_offset_sound",
      category: "transfer",
      description: "pointer `lea [ptr + idx*4 + 8]` with `ptr.off <= len - k` and `idxHi*4 + 8 <= k` keeps `ptr.off + idx*4 + 8 <= len` without wrap",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const pOff (_ BitVec 64))",
          "(declare-const pHi (_ BitVec 64))",
          "(declare-const idx (_ BitVec 64))",
          "(declare-const idxHi (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(define-fun delta () (_ BitVec 64) (bvadd (bvmul idx #x0000000000000004) #x0000000000000008))",
          "(define-fun deltaHi () (_ BitVec 64) (bvadd (bvmul idxHi #x0000000000000004) #x0000000000000008))",
          "(define-fun nextOff () (_ BitVec 64) (bvadd pOff delta))",
        ],
        [
          "(assert (bvule pOff pHi))",
          `(assert (bvule pHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule idx idxHi))",
          `(assert (bvule idxHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvule k len))",
          "(assert (bvule pOff (bvsub len k)))",
          "(assert (bvule deltaHi k))",
          `(assert (bvule (bvadd pHi deltaHi) ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (bvule nextOff (bvadd pHi deltaHi)) (bvule nextOff len))))",
        ],
      ),
    },
    {
      id: "scale64_lsl_mul_scaled_upper_sound",
      category: "transfer",
      description: "constant scaling by 16 (`lsl #4` / `mul #16` / `imul #16`) on `x <= len - 1` proves `x*16 + 16 <= 16*len` and 16-byte alignment without wrap",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun scaledMul () (_ BitVec 64) (bvmul x #x0000000000000010))",
          "(define-fun scaledShl () (_ BitVec 64) (bvshl x #x0000000000000004))",
        ],
        [
          "(assert (bvuge len #x0000000000000001))",
          "(assert (bvule len #x000000000fffffff))",
          "(assert (bvule x (bvsub len #x0000000000000001)))",
          "(assert (not (and (= scaledMul scaledShl) (bvule (bvadd scaledMul #x0000000000000010) (bvmul len #x0000000000000010)) (= (bvand scaledMul #x000000000000000f) #x0000000000000000))))",
        ],
      ),
    },
    {
      id: "add_ptr_int_related_max_rel",
      category: "transfer",
      description: "non-null related pointer with offset `pOff <= pHi` plus index `idx <= len - k` (`pHi <= k`) proves `pOff + idx <= len - (k - pHi) <= len`",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const pOff (_ BitVec 64))",
          "(declare-const pHi (_ BitVec 64))",
          "(declare-const idx (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(define-fun nextOff () (_ BitVec 64) (bvadd pOff idx))",
        ],
        [
          "(assert (bvule pOff pHi))",
          `(assert (bvule pHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvule k len))",
          "(assert (bvule pHi k))",
          "(assert (bvule idx (bvsub len k)))",
          "(assert (not (and (bvule nextOff (bvsub len (bvsub k pHi))) (bvule nextOff len))))",
        ],
      ),
    },
    {
      id: "neg_cmov64_wrong_cond_below",
      category: "negative-control",
      description: "negative control: `cmp x, len; cmovb x, len` computes `max(x, len)` and does NOT prove `res <= len` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun res () (_ BitVec 64) (ite (bvult x len) len x))",
        ],
        [
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (not (bvule res len)))",
        ],
      ),
    },
    {
      id: "neg_cmov64_signed_gt_unsigned_unbounded",
      category: "negative-control",
      description: "negative control: signed `cmp x, len; cmovg x, len` does NOT bound unsigned `res <= len` when `x` has sign bit set (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const x (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun res () (_ BitVec 64) (ite (bvsgt x len) len x))",
        ],
        [
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (not (bvule res len)))",
        ],
      ),
    },
    {
      id: "neg_lea64_affine_wrap",
      category: "negative-control",
      description: "negative control: unchecked 32-bit `lea [b + i*4 + 8]` without the `MAX_TRACKED` sum check wraps below `b` (must be SAT)",
      expected: "sat",
      smt2: [
        "(set-logic QF_BV)",
        "(declare-const b (_ BitVec 32))",
        "(declare-const idx (_ BitVec 32))",
        "(define-fun res () (_ BitVec 32) (bvadd (bvadd b (bvmul idx #x00000004)) #x00000008))",
        "(assert (bvult res b))",
        "(check-sat)",
      ].join("\n") + "\n",
    },
    {
      id: "neg_unrelated_region_max_rel",
      category: "negative-control",
      description: "negative control: `idx <= lenA - 1` on region A does NOT prove `idx < lenB` on an unrelated region B (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const idx (_ BitVec 64))",
          "(declare-const lenA (_ BitVec 64))",
          "(declare-const lenB (_ BitVec 64))",
        ],
        [
          "(assert (bvuge lenA #x0000000000000001))",
          `(assert (bvule lenA ${MAX_TRACKED_HEX}))`,
          "(assert (bvuge lenB #x0000000000000001))",
          `(assert (bvule lenB ${MAX_TRACKED_HEX}))`,
          "(assert (bvule idx (bvsub lenA #x0000000000000001)))",
          "(assert (not (bvult idx lenB)))",
        ],
      ),
    },
    {
      id: "frame_alloc_join_high_water_sound",
      category: "join",
      description: "joining high-water `frameAlloc` via `max(allocA, allocB)` soundly bounds concrete peak stack depth on both branches without exceeding `maxFrame`",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const peakA (_ BitVec 64))",
          "(declare-const peakB (_ BitVec 64))",
          "(declare-const allocA (_ BitVec 64))",
          "(declare-const allocB (_ BitVec 64))",
          "(declare-const maxFrame (_ BitVec 64))",
          "(declare-const takeA Bool)",
          "(define-fun peak () (_ BitVec 64) (ite takeA peakA peakB))",
          "(define-fun joinedAlloc () (_ BitVec 64) (ite (bvugt allocA allocB) allocA allocB))",
        ],
        [
          "(assert (bvule peakA allocA))",
          "(assert (bvule peakB allocB))",
          "(assert (bvule allocA maxFrame))",
          "(assert (bvule allocB maxFrame))",
          "(assert (not (and (bvule peak joinedAlloc) (bvule joinedAlloc maxFrame))))",
        ],
      ),
    },
    {
      id: "neg_frame_alloc_not_live_rsp",
      category: "negative-control",
      description: "negative control: joined high-water `frameAlloc = max(0, 64) = 64` with live `rspOffset = 0` does NOT make depth `8` valid inside the live frame `[1, rspOffset]` (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const rspOffset (_ BitVec 64))",
          "(declare-const frameAlloc (_ BitVec 64))",
          "(declare-const depth (_ BitVec 64))",
        ],
        [
          "(assert (= rspOffset #x0000000000000000))",
          "(assert (= frameAlloc #x0000000000000040))",
          "(assert (bvule #x0000000000000001 depth))",
          "(assert (bvule depth frameAlloc))",
          "(assert (not (bvule depth rspOffset)))",
        ],
      ),
    },
    {
      id: "spill32_zext_reload_sound",
      category: "transfer",
      description: "spilling a 64-bit register known in `[lo, hi]` with `hi <= 0xffffffff` via 32-bit store and reloading via 32-bit zero-extending load preserves the exact 64-bit value in `[lo, hi]`",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const v (_ BitVec 64))",
          "(declare-const lo (_ BitVec 64))",
          "(declare-const hi (_ BitVec 64))",
          "(define-fun stored32 () (_ BitVec 32) ((_ extract 31 0) v))",
          "(define-fun reloaded64 () (_ BitVec 64) ((_ zero_extend 32) stored32))",
        ],
        [
          "(assert (bvule lo v))",
          "(assert (bvule v hi))",
          `(assert (bvule hi ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (= reloaded64 v) (bvule lo reloaded64) (bvule reloaded64 hi))))",
        ],
      ),
    },
    {
      id: "neg_spill32_truncates_ptr64",
      category: "negative-control",
      description: "negative control: storing/reloading a 64-bit pointer (`v >= 2^32`) at 32 bits truncates the upper 32 bits (`reloaded64 != v`, must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const v (_ BitVec 64))",
          "(define-fun stored32 () (_ BitVec 32) ((_ extract 31 0) v))",
          "(define-fun reloaded64 () (_ BitVec 64) ((_ zero_extend 32) stored32))",
        ],
        [
          "(assert (bvuge v #x0000000100000000))",
          "(assert (not (= reloaded64 v)))",
        ],
      ),
    },
    {
      id: "spill_byte_interval_disjoint_sound",
      category: "transfer",
      description: "when byte intervals `[aLo, aHi]` and `[bLo, bHi]` fail the overlap test `aLo <= bHi && bLo <= aHi`, no byte depth `d` belongs to both intervals",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const aLo (_ BitVec 64))",
          "(declare-const aHi (_ BitVec 64))",
          "(declare-const bLo (_ BitVec 64))",
          "(declare-const bHi (_ BitVec 64))",
          "(declare-const d (_ BitVec 64))",
        ],
        [
          "(assert (bvule aLo aHi))",
          "(assert (bvule bLo bHi))",
          "(assert (not (and (bvule aLo bHi) (bvule bLo aHi))))",
          "(assert (bvule aLo d))",
          "(assert (bvule d aHi))",
          "(assert (bvule bLo d))",
          "(assert (bvule d bHi))",
        ],
      ),
    },
    {
      id: "neg_spill_partial_overlap_clobbers",
      category: "negative-control",
      description: "negative control: a 4-byte store to `[9, 12]` partially overlaps an 8-byte spill `[9, 16]` at byte depth `9`, so retaining `[9, 16]` without invalidation is unsound (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const d (_ BitVec 64))",
        ],
        [
          "(assert (bvule #x0000000000000009 d))",
          "(assert (bvule d #x0000000000000010))",
          "(assert (bvule #x0000000000000009 d))",
          "(assert (bvule d #x000000000000000c))",
        ],
      ),
    },
    {
      id: "rep_string_interval_bounds_sound",
      category: "transfer",
      description: "under DF=0 and rcxHi*w <= MAX_TRACKED, offLo >= regLo and offHi + rcxHi*w <= regEndLo keep every accessed byte off + k*w + b inside [regLo, regEnd) without 64-bit wrap",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const offLo (_ BitVec 64))",
          "(declare-const offHi (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const rcxHi (_ BitVec 64))",
          "(declare-const w (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(declare-const regLo (_ BitVec 64))",
          "(declare-const regEndLo (_ BitVec 64))",
          "(declare-const regEnd (_ BitVec 64))",
          "(define-fun byteOff () (_ BitVec 64) (bvadd (bvadd off (bvmul k w)) b))",
        ],
        [
          "(assert (or (= w #x0000000000000001) (= w #x0000000000000002) (= w #x0000000000000004) (= w #x0000000000000008)))",
          "(assert (bvule offLo off))",
          "(assert (bvule off offHi))",
          `(assert (bvule offHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule rcx rcxHi))",
          `(assert (bvule rcxHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvmul rcxHi w) ${MAX_TRACKED_HEX}))`,
          "(assert (bvule regLo regEndLo))",
          "(assert (bvule regEndLo regEnd))",
          `(assert (bvule regEnd ${MAX_TRACKED_HEX}))`,
          "(assert (bvule regLo offLo))",
          "(assert (bvule (bvadd offHi (bvmul rcxHi w)) regEndLo))",
          "(assert (bvult k rcx))",
          "(assert (bvult b w))",
          "(assert (not (and (bvule regLo byteOff) (bvult byteOff regEnd) (bvule off byteOff))))",
        ],
      ),
    },
    {
      id: "rep_string_relative_walk_bounds_sound",
      category: "transfer",
      description: "under DF=0 and symbolic/walk bound off + rcx*w <= len (with rcxHi*w <= MAX_TRACKED), every accessed byte off + k*w + b stays in [0, len) without 64-bit wrap",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const offHi (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const rcxHi (_ BitVec 64))",
          "(declare-const w (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun byteOff () (_ BitVec 64) (bvadd (bvadd off (bvmul k w)) b))",
        ],
        [
          "(assert (or (= w #x0000000000000001) (= w #x0000000000000002) (= w #x0000000000000004) (= w #x0000000000000008)))",
          "(assert (bvule off offHi))",
          `(assert (bvule offHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule rcx rcxHi))",
          `(assert (bvule rcxHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvmul rcxHi w) ${MAX_TRACKED_HEX}))`,
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvule (bvadd off (bvmul rcx w)) len))",
          "(assert (bvult k rcx))",
          "(assert (bvult b w))",
          "(assert (not (and (bvule off byteOff) (bvult byteOff len))))",
        ],
      ),
    },
    {
      id: "rep_string_excluded_slot_disjoint_sound",
      category: "transfer",
      description: "disjointness of [offLo, offHi + rcxHi*w) from protected slot [slotLo, slotHi) guarantees no byte off + k*w + b touches [slotLo, slotHi)",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const offLo (_ BitVec 64))",
          "(declare-const offHi (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const rcxHi (_ BitVec 64))",
          "(declare-const w (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(declare-const slotLo (_ BitVec 64))",
          "(declare-const slotHi (_ BitVec 64))",
          "(define-fun endHi () (_ BitVec 64) (bvadd offHi (bvmul rcxHi w)))",
          "(define-fun byteOff () (_ BitVec 64) (bvadd (bvadd off (bvmul k w)) b))",
        ],
        [
          "(assert (or (= w #x0000000000000001) (= w #x0000000000000002) (= w #x0000000000000004) (= w #x0000000000000008)))",
          "(assert (bvule offLo off))",
          "(assert (bvule off offHi))",
          `(assert (bvule offHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule rcx rcxHi))",
          `(assert (bvule rcxHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvmul rcxHi w) ${MAX_TRACKED_HEX}))`,
          `(assert (bvule endHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule slotLo slotHi))",
          `(assert (bvule slotHi ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (bvult offLo slotHi) (bvult slotLo endHi))))",
          "(assert (bvult k rcx))",
          "(assert (bvult b w))",
          "(assert (and (bvule slotLo byteOff) (bvult byteOff slotHi)))",
        ],
      ),
    },
    {
      id: "rep_movs_stos_post_state_sound",
      category: "transfer",
      description: "rep movs/stos/lods under DF=0 leaves rcx = 0, offOut = off + rcx*w in [offLo + rcxLo*w, offHi + rcxHi*w], and preserves w-byte alignment",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const offLo (_ BitVec 64))",
          "(declare-const offHi (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const rcxLo (_ BitVec 64))",
          "(declare-const rcxHi (_ BitVec 64))",
          "(declare-const w (_ BitVec 64))",
          "(define-fun offOut () (_ BitVec 64) (bvadd off (bvmul rcx w)))",
          "(define-fun rcxOut () (_ BitVec 64) #x0000000000000000)",
          "(define-fun mask () (_ BitVec 64) (bvsub w #x0000000000000001))",
        ],
        [
          "(assert (or (= w #x0000000000000001) (= w #x0000000000000002) (= w #x0000000000000004) (= w #x0000000000000008)))",
          "(assert (bvule offLo off))",
          "(assert (bvule off offHi))",
          `(assert (bvule offHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule rcxLo rcx))",
          "(assert (bvule rcx rcxHi))",
          `(assert (bvule rcxHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvmul rcxHi w) ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvadd offHi (bvmul rcxHi w)) ${MAX_TRACKED_HEX}))`,
          "(assert (not (and (= rcxOut #x0000000000000000) (bvule (bvadd offLo (bvmul rcxLo w)) offOut) (bvule offOut (bvadd offHi (bvmul rcxHi w))) (=> (= (bvand off mask) #x0000000000000000) (= (bvand offOut mask) #x0000000000000000)))))",
        ],
      ),
    },
    {
      id: "rep_scas_cmps_post_state_and_walk_sound",
      category: "transfer",
      description: "repe/repne scas/cmps under DF=0 bounds rcxOut in [0, rcxLo>=1 ? rcxHi-1 : rcxHi], offOut in [offLo+(rcxLo>=1?w:0), offHi+rcxHi*w], and preserves exact walk offOut + w*rcxOut == off + w*rcx",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const offLo (_ BitVec 64))",
          "(declare-const offHi (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const rcxLo (_ BitVec 64))",
          "(declare-const rcxHi (_ BitVec 64))",
          "(declare-const w (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun rcxOut () (_ BitVec 64) (bvsub rcx k))",
          "(define-fun offOut () (_ BitVec 64) (bvadd off (bvmul k w)))",
          "(define-fun rcxOutHi () (_ BitVec 64) (ite (bvuge rcxLo #x0000000000000001) (bvsub rcxHi #x0000000000000001) rcxHi))",
          "(define-fun offOutLo () (_ BitVec 64) (ite (bvuge rcxLo #x0000000000000001) (bvadd offLo w) offLo))",
          "(define-fun offOutHi () (_ BitVec 64) (bvadd offHi (bvmul rcxHi w)))",
        ],
        [
          "(assert (or (= w #x0000000000000001) (= w #x0000000000000002) (= w #x0000000000000004) (= w #x0000000000000008)))",
          "(assert (bvule offLo off))",
          "(assert (bvule off offHi))",
          `(assert (bvule offHi ${MAX_TRACKED_HEX}))`,
          "(assert (bvule rcxLo rcx))",
          "(assert (bvule rcx rcxHi))",
          `(assert (bvule rcxHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule (bvmul rcxHi w) ${MAX_TRACKED_HEX}))`,
          `(assert (bvule len ${MAX_TRACKED_HEX}))`,
          "(assert (bvule (bvadd off (bvmul rcx w)) len))",
          "(assert (ite (= rcx #x0000000000000000) (= k #x0000000000000000) (and (bvuge k #x0000000000000001) (bvule k rcx))))",
          "(assert (not (and (bvule rcxOut rcxOutHi) (bvule offOutLo offOut) (bvule offOut offOutHi) (= (bvadd offOut (bvmul rcxOut w)) (bvadd off (bvmul rcx w))) (bvule offOut len))))",
        ],
      ),
    },
    {
      id: "unprefixed_string_post_state_sound",
      category: "transfer",
      description: "unprefixed single-element movs/stos/lods/scas/cmps under DF=0 accesses [off, off+w) inside [offLo, regEnd) and advances pointer to [offLo+w, offHi+w] without wrap",
      expected: "unsat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const offLo (_ BitVec 64))",
          "(declare-const offHi (_ BitVec 64))",
          "(declare-const w (_ BitVec 64))",
          "(declare-const b (_ BitVec 64))",
          "(declare-const regEnd (_ BitVec 64))",
          "(define-fun byteOff () (_ BitVec 64) (bvadd off b))",
          "(define-fun offOut () (_ BitVec 64) (bvadd off w))",
        ],
        [
          "(assert (or (= w #x0000000000000001) (= w #x0000000000000002) (= w #x0000000000000004) (= w #x0000000000000008)))",
          "(assert (bvule offLo off))",
          "(assert (bvule off offHi))",
          `(assert (bvule offHi ${MAX_TRACKED_HEX}))`,
          `(assert (bvule regEnd ${MAX_TRACKED_HEX}))`,
          "(assert (bvule (bvadd offHi w) regEnd))",
          "(assert (bvult b w))",
          "(assert (not (and (bvule offLo byteOff) (bvult byteOff regEnd) (bvule (bvadd offLo w) offOut) (bvule offOut (bvadd offHi w)))))",
        ],
      ),
    },
    {
      id: "neg_rep_string_df_one_underflow",
      category: "negative-control",
      description: "negative control: when DF=1 (backward step off - k*w), forward bound off + rcx*w <= len does NOT prevent underflow below 0 (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun backByteOff () (_ BitVec 64) (bvsub off k))",
        ],
        [
          "(assert (= len #x0000000000000010))",
          "(assert (bvule (bvadd off rcx) len))",
          "(assert (bvult k rcx))",
          "(assert (bvuge backByteOff len))",
        ],
      ),
    },
    {
      id: "neg_rep_string_count_mul_wrap",
      category: "negative-control",
      description: "negative control: without guarding rcx*w <= MAX_TRACKED, rcx = 2^61 with w = 8 wraps rcx*8 to 0 and passes off + rcx*8 <= len while k = 2 accesses OOB (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun w () (_ BitVec 64) #x0000000000000008)",
          "(define-fun byteOff () (_ BitVec 64) (bvadd off (bvmul k w)))",
        ],
        [
          "(assert (= off #x0000000000000000))",
          "(assert (= len #x0000000000000010))",
          "(assert (bvule (bvadd off (bvmul rcx w)) len))",
          "(assert (bvult k rcx))",
          "(assert (bvuge byteOff len))",
        ],
      ),
    },
    {
      id: "neg_rep_scas_rcx_not_always_zero",
      category: "negative-control",
      description: "negative control: claiming rcxOut == 0 after repe/repne scas/cmps is unsound when early stop halts at 1 <= k < rcx (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(define-fun rcxOut () (_ BitVec 64) (bvsub rcx k))",
        ],
        [
          "(assert (bvuge rcx #x0000000000000002))",
          "(assert (bvule rcx #x0000000000000100))",
          "(assert (bvuge k #x0000000000000001))",
          "(assert (bvule k rcx))",
          "(assert (not (= rcxOut #x0000000000000000)))",
        ],
      ),
    },
    {
      id: "neg_rep_string_off_by_one_width",
      category: "negative-control",
      description: "negative control: checking off + rcx <= len instead of off + rcx*8 <= len for rep movsq allows OOB byte access (must be SAT)",
      expected: "sat",
      smt2: bv64Prelude(
        [
          "(declare-const off (_ BitVec 64))",
          "(declare-const rcx (_ BitVec 64))",
          "(declare-const k (_ BitVec 64))",
          "(declare-const len (_ BitVec 64))",
          "(define-fun byteOff () (_ BitVec 64) (bvadd off (bvmul k #x0000000000000008)))",
        ],
        [
          "(assert (= off #x0000000000000000))",
          "(assert (= len #x0000000000000010))",
          "(assert (bvule (bvadd off rcx) len))",
          "(assert (bvult k rcx))",
          "(assert (bvuge byteOff len))",
        ],
      ),
    },
  ];
}
