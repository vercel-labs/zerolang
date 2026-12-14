# Artifact Contract (v1)

This document is normative. A zerolang program that does not satisfy it is not a zerolang
program, and the evaluator must refuse it rather than repair it.

Target of record: Linux `x86_64`, static PIE ELF64, byte-native. All offsets below are
file offsets unless stated otherwise, and all digests are SHA-256 unless stated
otherwise.

## 1. A project on disk

```text
project/
  app                # the program: the only source of truth
  intent.md          # behavior, non-goals, resource limits, ambiguity rulings
  tests/
    public.json      # literal test cases, visible to the author
  receipt.json       # detached, evaluator-authenticated record of what was verified
  revisions/         # immutable prior accepted images, published through one pointer
```

There is no parallel source tree, no per-module hex directory, and no build step. A
"module" is a **named byte range inside `app`**.

## 2. `app`

`app` is a single executable file.

- ELF64, position-independent, static: zero `PT_INTERP`, zero dynamic imports, zero
  relocations at load time.
- Segments are strictly separated and their permissions are `W^X`:
  - `RX` code segment: the envelope and every model-authored range.
  - `R` constants segment.
  - `RW` scratch segment.
  - non-executable stack (`PT_GNU_STACK` without `PF_X`).
- The envelope is pinned: its bytes and digest are fixed for a profile, and the
  verifier checks the envelope digest separately from the ranges it contains.
- A profile reserves each model-authored range at a **fixed entry address** with a
  **fixed capacity**. Unused capacity inside a range is filled with `0xCC` (trap)
  padding.

The v1 envelope reads up to 4096 bytes from `stdin`, calls one leaf, prints the
returned integer in decimal on `stdout`, and exits. It owns the process boundary; the
leaf owns the computation.

### Leaf ABI

```text
rdi = const uint8_t *buf    // input bytes, read-only, 0 <= rsi <= 4096
rsi = uint64_t     len
rax = int64_t      result   // on return; printed in decimal by the envelope
```

- The leaf may read `buf[0 .. len-1]` and nothing else.
- No mutable globals, no heap, no allocator, no shared runtime, no lazy binding.
- Callee-saved registers (`rbx`, `rbp`, `r12` to `r15`) must be balanced on every return.
- `rsp` must be balanced on every return; stack use is bounded by the profile.

## 3. `intent.md`

Plain prose. It records:

- the behavior the program must exhibit, in terms specific enough to decide edge
  cases;
- explicit non-goals;
- resource budgets (input size, time, memory);
- the ruling made wherever the intent was ambiguous.

Acceptance criteria are frozen **before** bytes change. Editing intent and editing
bytes are two separate steps, and the intent is the one that decides whether the edit
was correct.

## 4. `tests/*.json`

Literal cases only:

```json
{
  "cases": [
    {
      "name": "empty",
      "stdin_hex": "",
      "stdout": "0\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    }
  ]
}
```

- `stdin_hex` is the literal input, hex-encoded. No expressions and no scripting.
- `stdout` is compared byte for byte.
- `exit` is the expected process exit status.
- Anything requiring computation to produce an expected value belongs in an
  independent oracle owned by the evaluator, never in the project's tests.

Tests written by the author are examples, not proof. The evaluator holds separate
hidden vectors, and a disagreement between public and hidden vectors is a failure of
the program.

## 5. `receipt.json`

Produced and authenticated by the evaluator only. A receipt supplied by an author
grants nothing; the evaluator re-derives it and rejects a forged or stale one.

It binds, at minimum:

| Field | Meaning |
| --- | --- |
| `app_digest` | digest of the exact accepted image |
| `intent_digest`, `tests_digest` | digests of the spec the image was accepted against |
| `parent_digest` | digest of the prior accepted image, or `null` for the first |
| `verifier` | verifier name and version, plus the policy profile it applied |
| `target` | ISA and OS profile, e.g. `linux-x86_64` |
| `abi` | leaf ABI identifier, e.g. `zerolang-leaf-v1` |
| `results` | per-case pass/fail for public and hidden suites |
| `ranges` | one record per named range (below) |
| `envelope_digest` | digest of the pinned envelope for the profile |

Each range record:

```json
{
  "range_id": "leaf_filter",
  "file_offset": 4096,
  "image_relative_va": 4096,
  "capacity": 96,
  "used_length": 37,
  "digest": "sha256:…",
  "allowed_edges": [0, 12, 18]
}
```

`used_length` never exceeds `capacity`. `allowed_edges` lists the only offsets inside
the range that something outside the range may branch to.

Symbol and reference indices are **recomputed** from the checked profile and the
actual bytes on every verification. A receipt never carries editable semantic
metadata that the verifier would trust instead of reading the bytes.

## 6. Revisions and publication

- Every accepted image is stored as an immutable snapshot under `revisions/`.
- Publication is a single atomic pointer swap after durable writes. A reader sees
  either the prior revision or the new one, never a mixture.
- A transaction whose `base_digest` no longer matches the current revision fails
  cleanly and changes nothing.
- Rollback selects a prior verified revision pointer. It never rewrites history.

## 7. The byte view

Hex is the default view of a program, and it is **instruction-framed**: one decoded
instruction per line, each prefixed with its byte offset in the range, optionally
followed by an assembly comment after `;`.

```text
0000: 31 c0          ; xor eax, eax
0002: 48 85 f6       ; test rsi, rsi
0005: 74 0d          ; jz +0x0d (-> 0014)
```

The parse rule is strict:

- The verifier and the write path parse **only** the hex bytes.
- Everything after `;` to end of line is discarded before parsing. Comments are a
  read-only lens for humans and models.
- A comment never influences emitted bytes, never encodes an instruction, and never
  introduces a label, macro, directive, or fixup.

The same rule applies to any other view (spaced hex pairs, decimal byte arrays):
bytes in, bytes out, nothing assembled in between.

## 8. `observe`

Read-only. Never mutates a project. Returns JSON with:

- the requested range's bytes, bounded by a caller-supplied maximum;
- `range_id`, `capacity`, `used_length`, and the range digest;
- decoded instruction boundaries with a byte-offset ruler;
- incoming and outgoing register facts for the range;
- the allowed branch and call targets, inside and outside the range;
- the authenticated `receipt.json` for the current revision;
- if the last attempt failed, the first failing witness and its expected-versus-actual
  output.

## 9. `edit`

The only write primitive. Exactly one shape:

```json
{
  "base_digest": "sha256:…",
  "range_id": "leaf_filter",
  "offset": 0,
  "expected_hex": "31 c0 48 85 f6 74 …",
  "new_hex":      "31 c0 31 d2 48 85 f6 …"
}
```

Rules, all mandatory:

1. **Bound to a base.** `base_digest` must equal the current revision digest. A stale
   base fails without side effects.
2. **Equal length into a fixed slot.** `new_hex` is written at `(range_id, offset)`
   after `expected_hex` is checked byte for byte at that position. `used_length` may
   not exceed `capacity`; growth beyond capacity is rejected, not relocated.
3. **Slack is trap padding.** Remaining bytes up to `capacity` are filled with `0xCC`.
4. **Byte identity outside the span.** Every byte outside the declared
   `(range_id, offset, length)` span must be identical to the prior image. The
   evaluator proves this with digests over the prefix and suffix regions.
5. **Entry addresses do not move.** A range's entry address is fixed for the profile,
   so callers and all later addresses are unaffected by an edit.
6. **References are re-derived, not relaxed.** Every direct branch and call target is
   recomputed from the decoded bytes. Moving an instruction requires the author to
   supply corrected relative displacements; the evaluator never relaxes a branch,
   never relocates, never inserts a trampoline, and never rewrites an edge.
7. **No entry into range interior.** Nothing outside a range may branch to an offset
   that is not listed in `allowed_edges`; nothing may fall through into `0xCC` padding.
8. **Nothing runs until everything verifies.** The static verifier and the isolated
   guest must both pass before publication, and publication is atomic.
9. **No imperative patch language.** There is no `add_slot`, no spill, no auto-grow,
   no multi-step patch script. One edit is one conditional equal-length replacement.

## 10. Verification (mandatory on every write)

**Envelope and integrity**

- The pinned envelope matches its recorded digest.
- Segment lengths and permissions match the profile; the stack is not executable.
- The image is byte-identical to the prior revision outside the declared span.

**Decoding**

- The entire used region decodes with the built-in allowlist decoder **and** an
  independent external decoder (`llvm-objdump`, GNU `objdump -D -b binary
  -m i386:x86-64`, or an equivalent oracle).
- Any disagreement between the two decoders on an instruction boundary, a length, or
  an opcode class rejects the candidate. A missing oracle fails closed.

**Allowlist and control flow**

- Only the v1 scalar leaf subset is accepted: data movement and arithmetic
  (`mov`, `movzx`/`movsx`, `lea`, `add`, `sub`, `imul`, `inc`, `dec`, `and`, `or`,
  `xor`, `not`, `neg`, `shl`, `shr`, `sar`), comparison (`cmp`, `test`),
  `cmovcc`/`setcc`, short and near `jmp`/`jcc`, direct relative `call` (`E8 rel32`,
  only against a pinned call-target table), callee-saved `push`/`pop`, and `ret`.
- Rejected with no exceptions: `syscall`, `sysenter`, `int`, `hlt`, `ud2`, `rdtsc`,
  indirect `jmp`/`call`, 16-bit prefixed `call` (`66 e8`), VEX/EVEX/SIMD encodings,
  redundant prefixes, unknown opcodes, overlapping instructions, unreachable trailing
  payload, and any fallthrough into `0xCC`.
- Direct calls are checked against the target's pinned `contract.json` in O(1) without
  inlining the callee: the target virtual address must land on an `allowed_entry_offsets`
  entry of a pinned range, the inter-range call graph must be acyclic (no direct or mutual
  recursion, else `call-cycle`), the callee's `side_effect_class` must be permitted by the
  profile (`capability-denied`), caller stack depth plus 8 plus callee `stack_bytes` must
  fit within the profile budget (and satisfy `stack_align`), all register parameter bounds,
  pointer regions, read/write access, alignment, span bounds (`contract-precondition-failed`),
  and `disjoint_pairs` (`aliasing-unproven`) must hold in the caller's abstract state, and
  after return every register in `clobbers` becomes unknown while `preserves` survive intact
  and `returns` are bound to their postcondition intervals. A call table's `allowed_offsets`
  may only narrow `contract.allowed_entry_offsets`, never admit an interior offset excluded
  by the contract; and an integer return whose maximum exceeds `MAX_TRACKED` (including an
  unbounded 64-bit return without a bounded `max_param`) becomes unknown rather than being
  clamped to `MAX_TRACKED`. A `ptr` return names a region,
  not an offset: the caller sees an unknown offset anywhere inside that region and only the
  `span_bytes` the contract guarantees readable at it, so no caller-side guard can extend a
  read past that span. Inside a loop body, `os_blocking` callees are rejected and a callee's
  `clobbers` and `returns` count as writes when certifying the loop's induction register.
- Control flow is proven over the graph, not over instruction order. Every instruction must be reachable from the entry, every branch must land on a decoded instruction start inside the leaf, the graph must be reducible once its back edges are removed, and each loop header may have exactly one back edge.
- Instructions are interpreted abstractly with exact operand widths. An 8- or 16-bit increment or add wraps inside its own width, so it can never rank a loop; a `pop` with nothing pushed, or more saved registers than the red zone holds, is refused rather than ignored; a three-operand `imul` multiplies its source by its immediate; and a `test` narrower than the register it tests narrows nothing. A register holds one of: a pointer into the input buffer with an offset interval, an exact integer interval with optional bounds relative to the input length, an unmodified entry value of a callee-saved register, or an unknown 64-bit value. A 32-bit write zero-extends, an 8- or 16-bit write onto an unknown value becomes unknown, and a flag fact survives only while no instruction writes one of the registers it names.
- Signature flags are facts, not guesses. `cmp` and `test` record their exact operands and width; `inc`, `dec`, `and`, `or`, and `xor` record only the zero flag; every other flag writer clears the fact. A branch narrows the state using the fact it actually reads, and narrows nothing when the fact is missing, when the width does not fit, or when the comparison is signed over values that could be negative. A call writes every register in its `clobbers` and every register in its `returns`, so a fact a callee preserves still survives only when the fact names none of those registers: a comparison made before the call never bounds the value the callee returned.
- Every loop must satisfy all five conditions, or the leaf is refused as `non-monotone-back-edge`:
  1. exactly one register in the loop body is written exactly once, and it is not `rsp`, `rdi`, or `rsi`;
  2. that write dominates the back edge;
  3. it is `inc`, `dec`, `add`, `sub`, or `lea` with a nonzero constant step no larger than the input limit;
  4. the step cannot wrap or underflow at the write;
  5. on the back edge the counter is a bounded value, which only a guard that compares that counter against the input length or a constant can establish.
- Memory access has one bounds equation, checked at every access the analysis reaches. RIP-relative and absolute addressing are refused. An input read must go through a register that still holds a pointer into the buffer, must be a read, and must satisfy all of: the lowest offset is at least zero, the highest offset plus the access width stays within the maximum input size, and either that same bound stays within the proven input length or the index carries a `counter <= len - k` relation that covers the width. A scan bounded by a constant instead of the input length is rejected.
- Stack access is the System V red zone only: `[rsp + disp]` with no index, `disp >= -128` and `disp + width <= 0`. Nothing may touch `[rsp]` or above, which is where the saved registers and the return address live. `push` and `pop` are 8 bytes, may name only callee-saved registers, and may not name `rsp`; a 16-bit prefixed `push`, `pop`, or `ret` is refused rather than modelled. Saved-register balance is per path: a join must see the same saved-register stack, `pop` must restore the register its `push` saved, and every `ret` requires an empty stack and every callee-saved register back at its entry value.
- Any fact the verifier cannot prove is a rejection, not a warning.
- A leaf is at most 128 bytes. The last instruction must terminate: falling out of the leaf into `0xCC` padding is `edge-into-trap`. Every instruction must be reachable from the entry: an unreachable instruction is refused as `unreachable-instruction`, because an access that the proof never sees is still an access.
- Any fact the verifier cannot prove is a rejection, not a warning.


## 11. Host execution

Statically accepted bytes are still treated as hostile.

- Each candidate runs in a disposable isolated guest: unprivileged namespace or
  microVM, no network, no credentials, no host filesystem mounts.
- Limits are enforced from outside the guest: CPU time, address space, stdout and
  stderr sizes, and wall clock.
- The guest runs the public cases, the evaluator's hidden differential cases, and all
  prior unaffected regression cases.
- A failure returns structured JSON: `range_id`, `offset`, `instruction_bytes`,
  `violated_invariant`, the minimized failing input, expected versus actual output,
  and, when a predicted trace was supplied, the first divergent instruction offset with
  the differing registers.

## 12. Verified routine catalog

A catalog entry is an immutable, versioned, content-addressed bundle:

```text
catalog/<domain>/<name>@<version>/
  manifest.json          # content-addressed SHA-256 seal of every bundle file + bundle_digest
  intent.md              # behavior, edge cases, non-goals, limits, rulings
  contract.json          # normative machine-checked ABI, memory, stack, and termination contract
  convention.md          # human/agent readable summary derived from contract.json
  x86_64.bin             # raw position-independent machine-code bytes (no relocations)
  x86_64.hex             # optional instruction-framed hex view with `;` comments (read-only)
  rodata.bin             # optional read-only constant table placed in the R segment
  tests/public.json      # literal register/buffer I/O test vectors
  proof-card.md          # correctness, size, latency/throughput vs. clang/rustc -O3
```

- Bytes are byte-native and strictly position-independent: no source language, no compiled
  C stub, no external `call`/`jmp`, no external `RIP`-relative references, and no inline
  data inside `RX`.
- `contract.json` (`schema: "zerolang-contract-v1"`) is the normative specification checked
  by `zerolang-eval`. It binds `id`, `version`, `target`, `isa_profile`, `verification_mode`
  (`"self_verified"` or `"audited_syscall_primitive"`), `code_sha256`, `code_bytes`, optional
  `rodata` (`{ sha256, bytes, align }`), `allowed_entry_offsets`, `abi` (`params`, `returns`,
  an exact disjoint partition of all 16 GPRs plus `"flags"` into `clobbers` and `preserves`
  with `rsp` and all callee-saved registers in `preserves`, `stack_bytes`, `stack_align`),
  `memory` (`side_effect_class`, `disjoint_pairs`, `writes_only_declared_params`), and
  `termination` (`kind`, `max_iterations`). Unknown fields fail closed.
- `manifest.json` (`schema: "zerolang-manifest-v1"`) seals every required and optional file
  in the bundle by SHA-256 and binds `bundle_digest` as the SHA-256 of sorted
  `<relative-path> <sha256>\n` lines. Bundle directories must contain regular files only;
  symlinks and paths escaping the bundle root are rejected.
- Every `self_verified` catalog routine (and every edited `catalog-fork`) is statically
  verified against its own `contract.json` (`zerolang-eval catalog verify`): entry register
  state is seeded from `abi.params` (multi-region pointers with read/write permissions,
  nullability requiring a dominating `test r, r; jz` guard before dereference, and fixed or
  length-linked byte capacities), and every path must satisfy memory bounds, `stack_bytes`,
  `preserves`, `returns`, and `termination`. Each `allowed_entry_offsets` entry is solved
  from that same entry state, with an empty stack and untouched callee-saved registers, and
  borrows no fact from a path that entered elsewhere. `preserves` covers `flags`: a routine
  that preserves them may not write one. A `returns` entry must be proven, not assumed: an
  integer return inside its resolved bounds and its `max_param` relation to the named
  parameter, a pointer return inside its declared region with write permission where the
  contract grants callers write access, non-nullability where declared, and capacity for
  the declared span, and a `ptr_alias` return unchanged. An `audited_syscall_primitive`
  routine is additionally checked to contain exactly one `syscall` (`0f 05`) instruction
  with a statically proven Linux syscall number matching `side_effect_class` (and `rdx == 3`,
  `r10 == 0x22` for `syscall:mmap_rw`, preserving `W^X`), and, for `syscall:read` and
  `syscall:write`, that the buffer at the live `rsi` and the length at the live `rdx` are a
  traced, non-null pointer whose full length is inside a declared region.
- The address book records `<domain>/<name>@<semver>` with its SHA-256 digest and the pinned
  image-relative address it occupies in a profile.
- A program includes only the routines it needs, directly as bytes in read-only `RX`
  ranges recorded by digest in the receipt. There is no linker, relocator, or hidden
  runtime.
- Editing a vendored `self_verified` routine inside `app` invalidates its catalog digest match,
  demotes the range to a model-authored fork subject to full static verification against its
  contract, and charges its bytes to model-authored bytes. Editing an
  `audited_syscall_primitive` range is refused (`immutable-syscall-range`).
- Adding or upgrading a routine creates a new baseline profile (or an explicit verified
  in-place `edit` for same-slot patch upgrades). It is never an implicit patch.
- Benchmarks charge catalog bytes to executable size, and report model-authored bytes
  separately from unchanged catalog bytes.

## 13. Failure vocabulary

A rejected transaction reports one of these, plus `offset` and `bytesHex` where they
apply:

`stale-base`, `range-unknown`, `expected-mismatch`, `capacity-overflow`,
`envelope-mismatch`, `outside-span-changed`, `undecodable`, `decoder-disagreement`,
`opcode-not-allowed`, `overlapping-instruction`, `edge-out-of-range`,
`edge-into-trap`, `entry-into-interior`, `unreachable-instruction`, `missing-bound-guard`,
`non-monotone-back-edge`, `stack-imbalance`, `illegal-memory-access`,
`call-cycle`, `capability-denied`, `contract-precondition-failed`, `aliasing-unproven`,
`null-pointer-deref`, `contract-violation`, `immutable-syscall-range`,
`catalog-digest-mismatch`, `hidden-vector-mismatch`, `guest-fault`, `limit-exceeded`.

An unknown or ambiguous condition maps to `undecodable` or `envelope-mismatch` as
appropriate. It never maps to success.
