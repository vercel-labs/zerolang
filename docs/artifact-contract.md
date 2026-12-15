# Artifact Contract (v1)

This document is normative. A zerolang program that does not satisfy it is not a zerolang
program, and the evaluator must refuse it rather than repair it.

Target of record: Linux `x86_64`, ELF64 executable. All offsets below are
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

- ELF64, statically linked and position-independent: no `PT_INTERP`, no dynamic section,
  and zero relocations at load time. The program cannot load code from outside itself.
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
- A project image is at most 1048576 bytes. A range whose offset plus capacity ends
  past that bound is refused: `capacity-overflow` for a `create` token, and
  `project-invalid` for a project file read from disk.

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

The key that authenticates a receipt belongs to the evaluator and is kept outside the
project (`~/.zerolang/key`, or the file named by `ZEROLANG_KEY_FILE`, created with owner-only
permissions on first use). A project is untrusted input, so a key file inside it is
ignored: an author who picks a key still cannot produce a receipt the evaluator accepts.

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
- Rollback restores the image of a revision on the project's authenticated history: the
  receipt of the target and the receipt of the current pointer were both signed by this
  evaluator, and one revision lies on the other's parent chain. A snapshot that matches
  only its own digest is not a rollback target.
- A publication or a rollback replaces `app` through a rename over that entry. Both refuse
  an `app`, or a project directory, that is a symbolic link, so a working image never lands
  outside the project.

## 7. The byte view

Hex is the default view of a program, and it is **instruction-framed**: one decoded
instruction per line, each prefixed with its byte offset in the range, optionally
followed by an assembly comment after `;`.

```text
0000: 31 c0          ; xor eax, eax
0002: 48 85 f6       ; test rsi, rsi
0005: 74 02          ; jz 0009
0007: 8a 07          ; mov al, byte [rdi]
0009: c3             ; ret
```

The parse rule is strict:

- The verifier and the write path parse **only** the hex.
- Everything after `;` to end of line is discarded before parsing. Comments are a
  read-only lens for humans and models.
- A comment never influences emitted bytes, never encodes an instruction, and never
  introduces a label into the bytes, a macro, a directive, or a fixup.

Diagnostic and lint lenses may read the comment to report a source line next to a byte
offset. A line-framed byte map reads a hex source without decoding it and reports, for
each line, the bytes it holds, its byte-offset ruler, its span kind, its label, and the
author comment. When a diagnostic has no decoded instruction for a line, it prints the
annotation under `authorComment`, labeled as an author comment and never as a decoded
mnemonic.

Three annotations have a meaning to those lenses:

- `; name: rest` defines the source-level label `name` at the first byte of that line,
  with `rest` as the author comment. `; name:` on a line of its own defines the label at
  the next byte. A label name starts with a letter, `.` or `_`, and continues with those
  and digits.
- `; data:` and `; code:` mark that line, and every following line, as data or code until
  the next marker. Lines without a marker are code. `data` and `code` are reserved names
  and are not labels.
- Any other annotation is only an author comment.

A label is a name a lens resolves to an offset. It is not a byte, a fixup, or a target the
program is built from; the bytes are complete without it.

The same rule applies to any other view (spaced hex pairs, decimal byte arrays):
bytes in, bytes out, nothing assembled in between.

### 7.1 Profiling a recorded sample stream

`zero profile --file <hex> --perf-input <samples>` maps the instruction pointers a
profiler recorded back to the lines of a hex source. It reads the bytes through the
byte map and never decodes them. It changes no byte and writes no file.

- The sample stream is `perf script` output, either `perf script -F ip,period,event`
  (`ip period event` per line, period and event optional) or `perf script` with its
  default fields (a header holding `<period> <event>:` and the address after it). Blank
  lines and `#` lines are ignored.
- An address becomes a byte offset by subtracting `--load-va`, which defaults to
  `0x0`. The address of a position-independent executable is its load base plus its
  file offset.
- The offset maps to the line the byte map holds it in, and to the range opened by the
  nearest label at or before it. A range runs from its label to the next label, or to
  the end of the bytes.
- A sample outside the bytes is unmapped. Its reason is `below-load-va` or `past-end`.
  The counts of mapped and unmapped samples and periods total every sample.
- Each line reports `samples` and `period` (the sum of the periods `perf` recorded for
  its samples), the share of all samples and of all periods in permille, its label and
  `rangeId`, its span kind, and its `authorComment` as written. A line reports the
  label it defines, which may be null, while `rangeId` names the range it belongs to.
- `--top <n>` sets how many hot lines and hot ranges the report keeps. The default is 20.
  Totals, unmapped addresses, and the listing always cover every sample.

A refused recording reports `perf-bad-ip` with the line number and the token that was
not an address, or `perf-empty` when it holds no samples.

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

- The entire used region decodes with the built-in allowlist decoder **and** a second
  decoder, written separately from the first and compiled into the same binary. A leaf
  is checked in process: no external disassembler runs, and no file is written for it.
- Any disagreement between the two decoders on an instruction boundary, a length, an
  opcode class, or the registers an instruction names — including which byte half of a
  register it names — rejects the candidate. A byte either decoder cannot account for
  rejects the candidate.

**Allowlist and control flow**

- Only the v1 scalar leaf subset is accepted: data movement and arithmetic
  (`mov`, `movzx`/`movsx`, `lea`, `add`, `sub`, `imul`, `inc`, `dec`, `and`, `or`,
  `xor`, `not`, `neg`, `shl`, `shr`, `sar`), comparison (`cmp`, `test`),
  `cmovcc`/`setcc`, short and near `jmp`/`jcc`, callee-saved `push`/`pop`, and `ret`.
- Rejected with no exceptions: `syscall`, `sysenter`, `int`, `hlt`, `ud2`, `rdtsc`,
  indirect `jmp`/`call`, VEX/EVEX/SIMD encodings, redundant prefixes, unknown
  opcodes, overlapping instructions, unreachable trailing payload, and any
  fallthrough into `0xCC`.
- A prefix is redundant when it changes nothing about the instruction it precedes. A REX
  bit is redundant when it selects, widens, or extends nothing in that instruction; a REX
  prefix with no bit set is redundant unless it renames one of the byte registers the
  instruction names, where `ah` becomes `spl`; a `66` prefix is redundant where the
  operand size does not follow it. A redundant prefix is refused.
- Control flow is proven over the graph, not over instruction order. Every instruction must be reachable from the entry, every branch must land on a decoded instruction start inside the leaf, the graph must be reducible once its back edges are removed, and each loop header may have exactly one back edge.
- Instructions are interpreted abstractly with exact operand widths. An 8- or 16-bit increment or add wraps inside its own width, so it can never rank a loop; a `pop` with nothing pushed, or more saved registers than the red zone holds, is refused rather than ignored; a three-operand `imul` multiplies its source by its immediate; and a `test` narrower than the register it tests narrows nothing. A register holds one of: a pointer into the input buffer with an offset interval, an exact integer interval with optional bounds relative to the input length, an unmodified entry value of a callee-saved register, or an unknown 64-bit value. A 32-bit write zero-extends, an 8- or 16-bit write onto an unknown value becomes unknown, and a flag fact survives only while no instruction writes one of the registers it names.
- Signature flags are facts, not guesses. `cmp` and `test` record their exact operands and width; `inc`, `dec`, `and`, `or`, and `xor` record only the zero flag; every other flag writer clears the fact. A fact also records the byte half it was read at, because `al` and `ah` are different storage: a comparison of one half never stands in for a comparison of the other, at a branch or at the join of two paths. A branch narrows the state using the fact it actually reads, and narrows nothing when the fact is missing, when the width does not fit, or when the comparison is signed over values that could be negative.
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

- Each candidate runs in a disposable isolated guest on Linux: its own unprivileged user,
  mount, net, ipc, uts, and pid namespaces, so it is PID 1 with no network interface and no
  credentials.
- No host path is reachable, by two independent means. The guest enters a directory created
  empty for the run when the host allows `chroot`, and it runs under a Landlock ruleset that
  allows no file system access at all, which needs no capability. A reply records both:
  `isolation.root` and `isolation.fs`, at least one of which is true. Ubuntu 24.04 and later
  deny every capability inside an unprivileged namespace, so `chroot` fails there and the
  ruleset is what holds. A host where neither holds runs no guest: the reply is a setup
  error, `isolation-unavailable`, and the exit status is 2.
- A host that cannot create those namespaces is a refusal, not a weaker run. Only an
  explicit lab opt-out (`--allow-no-namespaces`) runs without them, and every reply records
  whether namespaces were used (`isolation.namespaces`) and whether they were required
  (`isolation.required`). The opt-out is about namespaces alone: it does not stand in for a
  file system boundary, so on a host that also denies the ruleset the run is refused.
- The guest may issue only `read`, `write`, `exit_group`, and `rt_sigreturn`; every other
  syscall kills the process. It holds no descriptor beyond stdio.
- The verdict is the host's, not the guest's. The guest runs under `ptrace` from before
  its first instruction, and the outcome, the result in `rax`, and any fault come from
  stops the tracer observes and from the exit status. The only page the guest shares with
  the host holds addresses, and it is read-only before the first guest instruction.
- Limits are enforced from outside the guest: CPU time, address space, stdout and
  stderr sizes, and wall clock.
- The guest runs the public cases, the evaluator's hidden differential cases, and all
  prior unaffected regression cases.
- A failure returns structured JSON: `range_id`, `offset`, `instruction_bytes`,
  `violated_invariant`, the minimized failing input, expected versus actual output,
  and, when a predicted trace was supplied, the first divergent instruction offset with
  the differing registers.

### The host commands

`zerolang-eval run-leaf --code FILE` runs one leaf and prints one JSON object.
`trace-leaf` takes the same arguments and adds `--max-steps N`, plus `--predict FILE` for a
predicted trace. `--code` and `--stdin` accept a path, and the `-hex` forms take the bytes inline.

- Both resolve the guest helper from the evaluator's own installation and fail closed when it is
  missing. Neither looks in the working directory.
- Both verify the bytes before they run them. A leaf the verifier rejects is refused with
  `{"ok":false,"error":"unverified","code":…,"message":…}` and no guest starts. `--unverified` is
  the explicit escape for lab work on rejected bytes, and the report always says which happened.

| Field | Meaning |
| --- | --- |
| `ok` | true only when `outcome` is `returned` or `exited` |
| `outcome` | `returned`, `exited`, `trap`, `fault`, `seccomp`, `timeout`, `cpu-limit`, `step-limit`, or `setup` |
| `result`, `resultDec` | `rax` on return, as a 64-bit hex string and as a signed decimal |
| `exit` | the guest's own status, or 128 plus the signal that ended it |
| `stdout`, `stderr` | captured bytes, lowercase hex |
| `stdoutTruncated`, `stderrTruncated` | true when a cap stopped the capture |
| `signal`, `signalName` | the signal that ended the guest, or `null` |
| `fault` | `signal`, `code`, `offset` (null outside the leaf), `rip`, `addr`, and `registers`, or `null` |
| `isolation` | `seccomp` and `namespaces`: what the guest actually received |
| `addresses` | `code`, `input`, and `stackTop`: where the leaf, its input, and its stack were mapped |
| `limits` | the ceilings the helper enforced: `timeoutMs`, `cpuMs`, `rssBytes`, `stdoutCap`, `stderrCap` |
| `steps`, `trace` | one entry per executed instruction, with `offset`, `rax`, `rdi`, `rsi`, `rcx`, `rdx`, `r8` to `r11`, and `rflags`; `0` and `[]` when the run was not traced |
| `diff` | the first divergence from a prediction: `ok`, `steps`, `index`, `reason`, `offset`, `field`, `predicted`, `actual` |
| `verified` | whether the verifier accepted these bytes in this call |
| `wallUs` | wall clock in microseconds; 0 unless `--timings` is given |

Exit status is 0 for `returned` and `exited` with no prediction or a matching one, 1 for any other
outcome, for a refused leaf, or when a supplied prediction diverges even though the run itself
succeeded, and 2 when the command itself could not run. `diff` carries the divergence in that case.
The JSON is printed in every case.

## 12. Verified routine catalog

A catalog entry is an immutable, versioned bundle:

```text
catalog/<name>@<version>/
  intent.md
  tests/public.json
  x86_64.bin
  convention.md          # registers, clobbers, stack bytes, bounds, side-effect class
  proof-card.md          # correctness, size, latency/throughput vs. clang/rustc -O3
  contract.json          # the verifier's view: digests, ABI, memory and termination summary
  manifest.json          # a SHA-256 digest for every other file, and the bundle digest
```

- Versions start at `0.0.0`. A new version of a routine is a patch bump: `0.0.1`, `0.0.2`, and so on.
- Three places carry the version, and they hold the same string: the directory name, `version` in
  `contract.json`, and `version` in `manifest.json`.
- `manifest.json` lists a SHA-256 digest for each file in the bundle and seals the list in
  `bundle_digest`, the SHA-256 of the `<path> <sha256>\n` lines sorted by path. A new version is a
  new bundle with new digests.
- The bundle holds bytes only: no source language and no compiled C stub.
- The address book records `<name>@<semver>` with its SHA-256 digest and the pinned
  image-relative address it occupies in a profile.
- Integer parameters and returns carry `min` and `max` bounds. `max` is an exact safe
  integer or one of `"profile.max_input_bytes"`, `"profile.max_copy_bytes"`,
  `"profile.max_tracked"`, or `"profile.max_u64"`. `"profile.max_u64"` is the full
  unsigned 64-bit range and is valid only on a 64-bit unsigned declaration; the caller's
  tracked interval domain cannot represent it, so a call site holds that value unknown
  and never derives a narrower bound than the contract states. A declared return bound
  wider than the tracked integer domain leaves the return unknown, and only the parameter
  a contract names as `max_param` can bound it.
- A program embeds only the routines it needs, directly as bytes in read-only `RX`
  ranges recorded by digest in the receipt. There is no linker, relocator, or hidden
  runtime.
- Adding or upgrading a routine creates a new baseline profile. It is never an
  implicit patch to an existing one.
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
`hidden-vector-mismatch`, `receipt-untrusted`, `app-symlink`, `guest-fault`,
`limit-exceeded`.

An unknown or ambiguous condition maps to `undecodable` or `envelope-mismatch` as
appropriate. It never maps to success.
