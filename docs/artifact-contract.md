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
  project.json       # the range table, the ABI, and any catalog placement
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
  - `RX` code segment(s): one or more page-aligned executable `PT_LOAD` segments with no
    zero-filled tail (`p_filesz === p_memsz`), covering the envelope (when present) and
    every model-authored or catalog range, with all uncovered executable bytes filled with
    `0xCC` trap padding.
  - `R` constants segment.
  - `RW` scratch segment.
  - non-executable stack (`PT_GNU_STACK` without `PF_X`).
- The v1 envelope is pinned and required by default (`verify-elf --layout envelope`). For
  `ET_EXEC` images, the 141-byte fixed-base envelope and its SHA-256 digest are pinned at
  `0x401000` with `e_entry === 0x401000`. For static PIE `ET_DYN` images, the 147-byte
  RIP-relative envelope and its SHA-256 digest are pinned at image-relative `0x1000` with
  `e_entry === 0x1000`, and a writable scratch segment covers `[0x2000, 0x4000)`. In both
  forms, the verifier hashes the image's envelope bytes and checks both the bytes and the
  SHA-256 digest against the pin, and additional executable `PT_LOAD` segments or multi-page
  executable segments may carry ranges past the envelope page. Opt-in
  `verify-elf --layout standalone` verifies whole programs that carry no v1 envelope:
  `e_entry` must land at offset 0 of a declared non-empty authored or catalog range, and
  every W^X, coverage, inline-data, trap-padding, and syscall-policy check still applies
  across all executable segments.
- A native ELF project manifest (`project.json`) may declare an optional `allowed_syscalls`
  array of unique canonical Linux syscall names for its target architecture (at most 256
  entries, refused as `project-invalid` on `wasm32-*` targets or on unknown or duplicate
  names). When omitted, authored ranges may not issue `syscall` or `svc #0`. When present,
  `verify-elf` still scans every executable byte literally for `0f 05`, `0f 34`, `svc`,
  `hvc`, and `smc` across span boundaries, and permits an authored `syscall` / `svc #0` site
  only when it starts a decoded syscall instruction, no non-padding span contains an
  uncertified indirect jump, indirect call, or uncontrolled return (a `ret`/`retaa`/`retab` is
  allowed only inside a span entered solely via direct `call`/`bl` at offset 0 that issues no
  `syscall` and has statically proved stack balance, return-slot disjointness from
  `[entry_sp, entry_sp + 8)` on x86-64 or saved `x30` + PAC pairing on AArch64, and calls only
  return-slot-safe callees; certified read-only jump tables are allowed with their closed
  intra-span targets added to block leaders and CFG edges), every direct branch or call target
  from any envelope, catalog, or authored span lands on an instruction boundary and starts a
  new basic block, the syscall-number register (`rax` on x86-64 via full 32-bit or 64-bit
  constant load or self-zeroing, `x8` on AArch64) is statically proved constant along every
  intra-span CFG path via 3-level Kildall constant propagation, and that constant resolves to a
  name in `allowed_syscalls`. An `rt_sigaction` call also needs its `sa_handler` proved to be
  `SIG_DFL` (0) or `SIG_IGN` (1), or its `act` argument proved null, because a code address
  would enter a site with the interrupted registers instead of the proved constant. The `act`
  pointer may be null, point into a verified read-only `.rodata` struct whose 8-byte
  `sa_handler` is `0` or `1`, or name a stack/frame slot (`rbp`/`rsp` on x86-64, `sp`/`x29` on
  AArch64) written by one full-width store of constant `0` or `1` (immediate or tracked constant
  register) at the start of the field in the call's basic block without moving the base register
  between the store, `act` formation, and the syscall; a read-modify-write, a partial or
  overlapping store, or a rewrite through an indexed address, another stack/frame register, or
  an unknown base register is refused. An authored `rt_sigreturn` is refused as `elf-syscall`,
  because it restores a register context the verifier cannot model. A direct branch or call from
  outside a trusted span must land on that span's first byte, because any later entry runs its
  audited path with registers the audit did not describe. Any unproved,
  partial-register, branch-bypassed, return-hijackable, clobbered, hidden-immediate, or
  undeclared site fails closed with `elf-syscall`. Allowed authored, pinned `catalog/sys/*`, and
  startup-envelope sites report exact statically proved `syscall_number` and `syscall_name`
  fields (pinned `catalog/sys/*` sites without a proved constant or resolving to a permanently
  forbidden syscall fail closed with `elf-syscall`). Whole-project verification (`zero verify
  --project`) and project fuzzing (`zero fuzz --project`) keep the legacy `derived_syscalls`
  array frozen while emitting additive `proved_syscalls` (exact sorted proved syscall names
  without coarse `side_effect_class` expansion), `required_grants` (required operator grants
  from the canonical Linux syscall catalog), and `memory_proof` (per-syscall static memory-effect
  classification). `zero fuzz --project` resolves its default and `tests/fuzz.json` seccomp
  allowlist through `resolveExecutionPolicy` against `proved_syscalls` and the `fuzz` ceiling,
  and refuses permanently forbidden syscalls even when supplied via `--allow-syscalls`.
  Independently of `allowed_syscalls`, while the image holds a span whose bytes are trusted (the
  envelope, an audited catalog syscall primitive, or a catalog placement whose bytes match the
  bundle it names), a span whose bytes the project wrote may contain no indirect jump or indirect
  call, and no return it cannot vouch for: an unresolved target is chosen at run time and could be
  a trusted `syscall` instruction. A return is accepted in such a span only when the span is
  entered solely via direct `call`/`bl` at offset 0, or is the entry the loader starts with its
  own stack, and its body is held to the rule above: no `syscall`, no call, no memory write, no
  stack-pointer or `x30` write, and only a plain `ret`. The body rule cannot be relaxed to
  "writes only its own data": the return slot can be reached through an alias of the stack
  pointer built from any register, through an `lea`, through a 32-bit copy, through a spill and
  reload, or by a caller that passes the stack pointer as an argument. A catalog placement that
  matches its bundle keeps the bundle's own returns.
- A profile reserves each model-authored range at a **fixed entry address** with a
  **fixed capacity**. Unused capacity inside a range is filled with `0xCC` (trap)
  padding.
- A range's `used_length` names the bytes it holds. A range that declares bytes past the
  end of `app` is refused as `image-truncated`: the verifier never reads and certifies a
  shorter leaf in its place.
- A project's ranges are disjoint slots. Two ranges that overlap, or two ranges with the
  same name, are refused: a write through one range may not change a byte another
  range's receipt covers.
- On WebAssembly targets (`wasm32-*`, `wasm64-*`), a range may declare `"kind": "data"`
  alongside `"wasm_data_segment"` (0-based Data section index), `"segment_mode"` (`"active"`
  or `"passive"`), optional `"access"` (`"read"` or `"read_write"`), and for active segments
  `"memory_offset"` (and optional `"memory_index"`, default `0`). Passive segments omit or set
  `"memory_offset": null`. `verifyProject` proves that the full `[file_offset, file_offset +
  capacity)` span lies inside the decoded Data segment payload, never overlaps any decoded code
  body, matches the segment mode and active constant initializer offset, respects declared
  `memory_subregions`, and still runs whole-module `verifyWasmModuleLeaf`.
- A range's capacity is bounded by the profile the project's `abi` names: the leaf
  profile (`zerolang-leaf-v1`) reserves a 128-byte slot, the v2 function profile
  (`zerolang-func-v2`) reserves 4096 bytes, the SIMD profile
  (`zerolang-simd-v1`) reserves 4096 bytes, and the module and v2 large-code profiles
  (`zerolang-module-v1`, `zerolang-simd-v2`, `zerolang-sse4-v2`, `zerolang-avx2-v2`,
  `zerolang-avx512-v2`, `zerolang-kernel-avx512-v2` on `linux-x86_64`, and
  `zerolang-neon-arm64-v2`, `zerolang-module-arm64-v1` on `linux-aarch64`) reserve
  65536 bytes. `zero create --abi <id>` selects the
  project's ABI (defaulting to `zerolang-leaf-v1`), and every project command verifies
  ranges against `profileForAbi(project.abi)`. A capacity past the profile's bound is
  `capacity-overflow` for a `create` token and `project-invalid` for a project file.
- A project image defaults to at most `1048576` bytes (`MAX_IMAGE_BYTES`, 1 MiB) and may be
  raised opt-in with `--max-image-bytes <n>` up to `67108864` bytes (`MAX_HARDENING_IMAGE_BYTES`,
  64 MiB) on `create`, `project-range`, `verify`, `verify-elf` (all layouts), and `audit`. A range
  whose offset plus capacity ends past the active bound is refused: `capacity-overflow` for a
  `create` or `project-range` token, and `project-invalid` for a project file read from disk.
- ELF64 `PT_LOAD` segments must satisfy System V gABI page-congruence (`p_offset % page ==
  p_vaddr % page`) and have strictly disjoint rounded virtual pages (`[floor(vaddr/page)*page,
  ceil((vaddr+memsz)/page)*page)`) so no two segments share a mapped page or weaken `W^X` (a
  shared rounded page with both `PF_W` and `PF_X` is refused as `elf-wx`; other shared rounded
  pages are refused as `elf-segment-overlap`). For executable (`PF_X`) `PT_LOAD` segments,
  every byte in any Linux kernel-mapped rounded-down prefix `[floor(p_offset/page)*page, p_offset)`
  must be architecture trap padding (`0xCC` on x86-64, `brk #0` on AArch64), raw-byte syscall and
  CET/BTI scans cover `[floor(p_offset/page)*page, p_offset+p_filesz)`, and any direct branch or
  call landing in the rounded-down prefix or rounded-up page tail is refused as `edge-into-trap`. `e_ident[EI_OSABI]` accepts `0` (`ELFOSABI_NONE`)
  and `3` (`ELFOSABI_GNU`) in both `verifyElf` and `inspectImageEnvelope`, and `e_shnum` is
  bounded by `MAX_SECTION_HEADERS = 4096`. On any non-executable `PT_LOAD` segment (both
  BSS-only and combined `.data` + `.bss` segments), `--max-bss-bytes` bounds the zero-filled
  BSS tail `(p_memsz - p_filesz)` (default `1048576`, up to `268435456`), while executable
  segments still require `p_memsz === p_filesz`. `PT_TLS` remains refused in `envelope` and
  `standalone` modes.
- Standalone (`--layout standalone`) ELF64 binaries using optional ISA extensions may place a
  pinned byte-for-byte startup CPU feature gate verbatim at `e_entry` (falling through directly
  to `e_entry + gate.length` on pass or exiting `126` via `exit_group` on failure): x86-64
  `V2`, `AES` (v2+AES+PCLMUL), `SHA` (v2+SHA), `CRYPTO` (v2+AES+PCLMUL+SHA+ADX), `AVX2` (v3),
  and `AVX512` (v4) (each with a `_CET` leading-`endbr64` variant), and AArch64 Linux `auxv`
  `AT_HWCAP` gates `CRC32`, `LSE`, `AES` (AES+PMULL), `SHA` (SHA1+SHA256), `CRYPTO`
  (AES+PMULL+SHA1+SHA256+CRC32+LSE), and `DOTPROD` (each with a `_BTI` leading-`bti c` variant).
- `verify-elf --layout hardening` reports `relro_4k` and `relro_64k` on `elf.hardening`
  (loader-effective `_dl_protect_relro` coverage at 4 KiB and 64 KiB runtime page sizes)
  alongside the conservative `relro` field (64 KiB on AArch64, 4 KiB on x86-64).

The v1 envelope reads up to 4096 bytes from `stdin`, calls one leaf, prints the
returned integer in decimal on `stdout`, and exits. It owns the process boundary. The
leaf owns the computation.

A project may start from a template, which carries a hand-authored container in front of its
range and a starter leaf. This build ships `elf64-pie` (static PIE ELF64 with the 147-byte
pinned PIE startup envelope at `0x1000`, `leaf_main` at `0x1100`, RW scratch at `0x2000`,
and non-executable `PT_GNU_STACK`), `elf64-pie-cet` (CET-hardened static PIE ELF64 with
a 56-byte `PT_GNU_PROPERTY` header and 32-byte `NT_GNU_PROPERTY_TYPE_0` note declaring
`IBT | SHSTK`, 4 KiB unmapped virtual guard gaps at `[0x1000, 0x2000)` and `[0x3000, 0x4000)`,
the 151-byte pinned CET PIE envelope beginning with `endbr64` at `0x2000`, `leaf_main` at
`0x2100`, and RW scratch at `0x4000`), and `elf64-pie-arm64` (Linux AArch64 static PIE ELF64
with the 160-byte pinned AArch64 PIE startup envelope at `0x1000`, `leaf_main` at `0x1100`,
RW scratch at `0x2000`, `brk #0` trap padding, and non-executable `PT_GNU_STACK`). Template projects also scaffold a default
`tests/fuzz.json`. `verify-elf` reports `elf.hardening` (`wx`, `nx_stack`, `guard_gaps`,
`cet_ibt`, `cet_shstk`, `cet_marker_present`, `cet_runtime_enforced`, `entry_endbr64`) and accepts `--max-bss-bytes`, `--require-guard-gaps`,
`--cet optional|required`, and `--indirect-targets`. `cet_ibt` and `cet_shstk` are on only
when every `GNU_PROPERTY_X86_FEATURE_1_AND` entry in the image sets that bit (`cet_marker_present`
is true iff both static note bits are set; `cet_runtime_enforced` is `"unverified"` because static
ELF verification does not attest runtime kernel/CPU activation): the entries are
ANDed across all notes, so notes that disagree leave the feature off, as a loader reads them.
With `--cet required`, every executable byte offset is scanned for the
four-byte `endbr64` pattern, including offsets inside another instruction's immediate or
displacement and offsets that straddle two adjacent ranges, and a match is refused unless it
is `e_entry`, the start of a declared range, an allowed edge, or a declared indirect target.
The container and envelope are fixed bytes, so a write to the range never rewrites
them. Receipts for an ELF64 project carry the SHA-256 digest of the pinned envelope, and
receipt verification re-hashes the envelope bytes from `app` and refuses any mismatch as
`envelope-mismatch`. Raw-range projects without an ELF64 header record `"none:unpinned"`.

### Leaf ABI

```text
rdi = const uint8_t *buf    // input bytes, read-only, 0 <= rsi <= 4096
rsi = uint64_t     len
rax = int64_t      result   // on return; printed in decimal by the envelope
```

- The leaf may read `buf[0 .. len-1]` and nothing else.
- No mutable globals, no heap, no allocator, no shared runtime, no lazy binding.
- Callee-saved registers (`rbx`, `rbp`, `r12` to `r15`) must be balanced on every return.
- `rsp` must be balanced on every return. Stack use is bounded by the profile.

## 3. `intent.md`

Plain freeform Markdown prose with no schema. Tooling hashes `intent.md` as raw bytes into
`intent_digest`. Non-evaluator read-only verification commands (`zero verify --project`,
`zero verify-elf --project`, `zero audit --project`) tolerate absent `intent.md` or
`tests/public.json` and represent an absent file with the sentinel digest `"none:absent"`
(`ABSENT_FILE_DIGEST`), distinct from the SHA-256 of an empty file so an absent file never
aliases a present empty file during receipt verification. Evaluator commands (`create`,
`write`, `edit`, `test`, `receipt`, `rollback`) still require both files on disk.

For a routine or catalog item, `intent.md` records:

- the behavior the routine must exhibit, in terms specific enough to decide edge cases
- explicit non-goals
- resource budgets (input size, time, memory, stack depth)
- the ruling made wherever the intent was ambiguous

For a project or whole program, `intent.md` adds five product-level topics at the top:

- purpose
- users
- ordered priorities
- out of scope
- trade-offs

Acceptance criteria are frozen **before** bytes change. Editing intent and editing bytes
are two separate steps, and the intent is the one that decides whether the edit was
correct. An edit to `intent.md` lands in its own commit touching no `.hex`,
`contract.json`, `spec.json`, or test files, with approval from the project owner.

Developers work with agents by chatting, and every artifact comes out of those
conversations. An agent writes `intent.md`, and developers read and review it rather than
reviewing `spec.json` manually. Author agents read `intent.md`, derive the machine code,
`contract.json`, `spec.json`, proofs, and tests from it, and stop to ask when a request
conflicts with `intent.md` or leaves a corner case ambiguous. Other agents review every
pull request adversarially and audit all artifacts on a regular cadence. They verify that
the machine code, `spec.json`, `contract.json`, proofs, and tests match `intent.md` and
raise any mismatches, conflicts, or uncovered edge cases as flags to the developers.
`zero` checks the bytes against `spec.json` and runs the tests.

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
grants nothing. The evaluator re-derives it and rejects a forged or stale one.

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
| `verifier` | verifier name and version, policy profile it applied, and optional `build_fingerprint` (omitted when absent) |
| `target` | ISA and OS profile, e.g. `linux-x86_64` |
| `abi` | leaf ABI identifier, e.g. `zerolang-leaf-v1` |
| `results` | per-case pass/fail for public and hidden suites |
| `ranges` | one record per named range (below) |
| `envelope_digest` | SHA-256 digest of the pinned startup envelope re-derived from `app`, or `"none:unpinned"` for raw-range projects |
| `exceptions_digest` | optional SHA-256 digest of `exceptions.json` when the project carries reviewed exceptions (omitted when absent) |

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
the range that something outside the range may branch to. It is a JSON array of
integers, strictly increasing and shorter than the range has offsets, and a value of
any other shape is refused before a comparison reads it. The ranges of one image hold
at most as many edge entries, counted together, as the image has bytes, and a longer
list is refused as `elf-region` before an instruction is decoded. Range records name
disjoint slots inside the image, and a receipt whose ranges overlap or run past the
image is refused. `digest` covers the range's used bytes and is re-derived from the
image on every check.

A range that holds a catalog placement carries one more field, and no other range has it:

```json
{
  "bundle": { "id": "core/memchr", "version": "0.0.0", "digest": "sha256:…" }
}
```

`digest` is the bundle digest, the same value the project pins. A receipt written before
placements existed has no such field on any range, and its canonical form is unchanged.

Symbol and reference indices are **recomputed** from the checked profile and the
actual bytes on every verification. A receipt never carries editable semantic
metadata that the verifier would trust instead of reading the bytes.

## 6. Revisions and publication

- Every accepted image is stored as an immutable snapshot under `revisions/`.
- Publication is a single atomic pointer swap after durable writes. A reader sees
  either the prior revision or the new one, never a mixture. The pointer is written to a
  fresh temporary name created exclusively and renamed over `current.json`, so a
  symbolic link planted at a temporary name is neither followed nor replaced.
- A transaction whose `base_digest` no longer matches the current revision fails
  cleanly and changes nothing.
- Rollback selects a prior verified revision pointer. It never rewrites history.
- Rollback restores the image of a revision on the project's authenticated history: the
  receipt of the target and the receipt of the current pointer were both signed by this
  evaluator, and one revision lies on the other's parent chain. A snapshot that matches
  only its own digest is not a rollback target.
- Rollback restores the range table with the image: `project.json` takes the ranges the
  target receipt recorded, so the lengths on disk are the lengths that receipt verified.
- Rollback restores `intent.md` and `tests/public.json` with the image, because they are the
  criteria that revision's receipt names. The target's receipt is checked against the criteria
  stored with it, so a rollback across a write that replaced the criteria restores both. A
  snapshot stored before the criteria were kept beside the image has neither file, and it is a
  rollback target only while the project's working criteria still hash to the digests its
  receipt names. Otherwise the rollback is refused as `receipt-untrusted` and nothing moves.
  A rollback that refuses puts the table back as it was. Fields a rollback does not set stay as
  they were. `catalog_ranges` is rebuilt from the restored table: it carries one record,
  re-derived from the bundle that range pins, for each range the restored table places, and no
  record for a range the target revision does not place.
- A publication or a rollback replaces `app` through a rename over that entry. Both refuse
  an `app`, or a project directory, that is a symbolic link, so a working image never lands
  outside the project.

## 7. The byte view

Hex is the default view of a program, and it is **instruction-framed**: one decoded
instruction per line, each prefixed with its byte offset in the range, optionally
followed by an assembly comment after `;`.

See the [annotated byte view](content/docs/program-format/byte-view.mdx) for an example.

The parse rule is strict:

- The verifier and the write path parse **only** the hex.
- Everything after `;` to end of line is discarded before parsing. Comments are a
  read-only aid for people and agents.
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
program is built from. The bytes are complete without it.

A diagnostic prints that framing as one `source` object, beside its own report and never in
place of it:

| Field | Meaning |
| --- | --- |
| `file` | the source the line came from, as the caller named it |
| `line` | the 1-based line that holds the offset, or `null` when no line does |
| `label` | the label that line defines, or the label-only line it sits under, or `null` |
| `rangeId` | the range the bytes came from, when the caller names one, otherwise `null` |
| `offset` | the byte offset searched |
| `authorComment` | the author's own comment on that line, verbatim, not a mnemonic |
| `contextLines` | one line of context on each side: `line` and `text` as written |
| `fromLabelLine` | true when the label comes from a line of its own above the bytes |

`zero verify-leaf --file` and `zero run-leaf --source` print it, and `zero run-elf
--source` prints it for a whole image (see §11).

Two read-only checks compare what a line says with the bytes it already holds. Neither
one decodes an instruction, and neither changes a byte.

- `ruler-mismatch`: a written ruler differs from the line's byte offset. `--base` sets
  the origin when it is given. Otherwise the first ruler names the offset of its own
  line's first byte, and any bytes before that line are measured back from there.
- `branch-target-mismatch`: a line whose bytes start `eb`, `e9`, `e8`, `70`–`7f`, or
  `0f 80`–`0f 8f` carries its displacement in its own bytes. A comment on that line that
  names a target must name the target those bytes reach. The branch may run past the end
  of its line. The displacement is read from the source where the instruction continues,
  and only the branch's own bytes decide the next offset.

A comment names a target after its mnemonic, in one of three forms:

- a hex offset in the ruler's notation: `; jz 0009`, `; jz 0x9`.
- a displacement from the next instruction: `; jb +0x0e`, `; jmp -0x09`.
- a label the source defines: `; jz restore`.

Any of them may be restated in parentheses, as in `; je +0x30 (-> 0035)`, and the second
statement is checked too. A comment that names another transfer than the bytes start, such
as `call` on a line that begins `eb`, is also a `branch-target-mismatch`. A label the
source never defines is `label-unknown`, and a label defined at two offsets is
`label-duplicate`. A line inside a `; data:` span is not read for branches.

A comment that names a target is also checked against the decode, and that check is the
verifier's own: the lens above reads the displacement out of the bytes, while the
verifier decodes the line and compares the target the instruction reaches with the name.
The same forms name a target, and the same labels define one.

```text
0000: 53               ; push rbx
0001: 48 85 f6         ; test rsi, rsi
0004: 74 03            ; jz restore
0006: 48 ff c3         ; inc rbx
0009: 5b               ; restore: pop rbx
000a: c3               ; ret
```

The decoded target is what the claim is compared with, not the ruler. A target that
differs from the name is refused as `branch-target-mismatch`, including when it is a
valid instruction start: a displacement one byte short of its label lands on the
instruction before it, which the graph accepts and this check refuses. A name the source
never defines is `label-unknown`, a label defined at two offsets is `label-duplicate`,
and a comment that names a call where the line decodes to a jump is
`branch-kind-mismatch`. The refusal reports the source line, the name as written, the
offset it resolves to, and the target the bytes reach. A source with no branch or call
annotation makes no claim and is checked by the decode, the graph, and the cross-check
alone.

A call into another range leaves the leaf, so its source names the address the callee is
pinned at, which is the caller's `caller_va` plus the displacement the bytes carry. When
the verifier is given a call context, a call annotation is accepted when it names either
that address or the offset inside the leaf, and a name that matches neither is
`branch-target-mismatch`. A jump names an offset inside the leaf, never an address.

The same rule applies to any other view (spaced hex pairs, decimal byte arrays):
bytes in, bytes out, nothing assembled in between.

`zero pack --file <path.hex> --out <path> [--executable]` writes the literal authored hex
bytes of a regular `.hex` file (up to 16 MiB of source text) to `--out`, stripping `;`
comments and zero-filling skipped ruler gaps (up to the 64 MiB gap bound). It never
assembles, relocates, or synthesizes any byte, refuses backward or oversized rulers and
symlink targets (`O_NOFOLLOW`), and sets mode `0755` on the open descriptor when
`--executable` is passed.

### 7.1 Profiling a recorded sample stream

`zero profile --file <hex> --perf-input <samples>` maps the instruction pointers a
profiler recorded back to the lines of a hex source. It reads the bytes through the
byte map and never decodes them. It changes no byte and writes no file.

- The sample stream is `perf script` output. `perf` fixes the field order regardless of
  the order `-F` names them in, so the address comes last and a line reads `period
  event: address` for `-F ip,period,event`, `period address` for `-F ip,period`,
  `address` for `-F ip`, and `address symbol (object)` when the symbol and the object
  are asked for. The default field set puts a header of `comm tid time: period event:`
  in front. A hand-written pair list is read as `address period [event]`, with the
  address first when it carries an `0x` prefix, and without the prefix a two-field line
  is read in `perf`'s order, period first. Blank lines and `#` lines are ignored.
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

Read-only. Never mutates a project. It reads the current revision, authenticates its receipt,
and reports one range. Without `--range` it reports the first range the receipt records.

The report holds:

- `revision`: the digest of the current revision.
- `range_id`, `file_offset`, `image_relative_va`, `capacity`, `used_length`, and `digest`,
  the digest of the range's used bytes.
- `bytes_hex`: the used bytes of the range.
- `allowed_edges`: the offsets inside the range a caller may enter.
- `receipt_digest`: the digest of the sealed receipt of the current revision.
- `instructions`: the decoded instruction boundaries of the used bytes, each with `offset`,
  `length`, `bytes_hex`, `op`, and `target`, the offset a direct transfer reaches (null for
  every other instruction). An empty list means the bytes did not decode.
- `flow`, with `--flow` only, because a large range carries one state per instruction: the
  verifier's abstract state before every instruction, solved the way `test` and `edit` verify
  the range, with the project's ABI profile and the call targets the receipt's catalog
  placements resolve. It is either
  `{"ok": true, "steps": [{"offset": <n>, "state": <state>}, ...]}`, one step per instruction
  in the same order as `instructions`, or `{"ok": false, "code": <code>, "message": <text>,
  "offset": <n|null>}` when the verifier proves nothing for the range. A range that holds a
  catalog placement reports `catalog-range`, because its bundle contract verifies it and no
  leaf proof exists for it.

One `state` reports what the verifier proved before an instruction:

- `length`: `region`, the region the length variable measures, with `lo` and `hi`, the bounds
  proven at this point.
- `registers`: the registers holding a proven value, in register order, each with a `name`
  and a `value` of kind `int` (`lo`, `hi`, `max_minus_len`) or `ptr` (`region`, `off_lo`,
  `off_hi`, `nullable`, `max_off_minus_len`).
- `saved`: the callee-saved registers that still hold the value they arrived with.
- `frame`: `rsp_offset`, how far the current `rsp` sits below the entry `rsp`, `frame_bytes`,
  the deepest frame any path reached, `pushes`, and `slots`, each slot at its `depth` below
  the entry `rsp` with a `value` (`saved <reg>`, `spill <value>`, or `local`).
- `flags`: the last comparison the flags hold, as `cmp rdx,rsi`, `test rsi,rsi`, or
  `zf(rax) = 0`, or null.
- `regions`: every other region a pointer may name, with `id`, `len_lo`, `len_hi`,
  `writable`, and `related`.

A project with no published revision reports `ranges` 0. An unknown range name is refused as
`range-unknown`, and a receipt that does not authenticate is refused as `receipt-untrusted`
before anything from it is reported.

## 9. `edit` and `write`

Two write primitives, each with exactly one shape. `edit` replaces bytes inside the length a
range already declares. `write` is the command that declares the length: it replaces a range's
bytes, sets `used_length` to the new leaf's size, and refills the rest of the capacity with
`0xCC`.

### `edit`

```json
{
  "base_digest": "sha256:…",
  "range_id": "leaf_filter",
  "offset": 0,
  "expected_hex": "31 c0 48 85 f6 74 …",
  "new_hex":      "31 c0 31 d2 48 85 f6 …"
}
```

### `write`

```json
{
  "base_digest": "sha256:…",
  "range_id": "leaf_main",
  "leaf_hex": "31 c0 48 89 f0 c3",
  "intent_sha256": "sha256:…",
  "tests_sha256": "sha256:…"
}
```

`intent_sha256` and `tests_sha256` are present only on the first authored write over a skeleton,
where they name the criteria the leaf is accepted against. A later write that names them is
refused as `criteria-frozen`.

A write that publishes a shorter leaf than the range held moves `used_length` down and republishes
the trap padding behind it. The range's `file_offset` and `capacity` are not part of the request:
they are fixed for the profile and never move.

Rules, all mandatory, for both primitives:

1. **Bound to a base.** `base_digest` must equal the current revision digest. A stale
   base fails without side effects.
2. **Equal length into a fixed slot, or a declared length.** An edit writes `new_hex` at
   `(range_id, offset)` after `expected_hex` is checked byte for byte at that position, and
   `offset + length` may not exceed `used_length`. A write replaces the range's bytes and sets
   `used_length` to the leaf's length, which may not exceed the range's `capacity`.
3. **Slack is trap padding.** Remaining bytes up to `capacity` are filled with `0xCC`.
   Every command that checks an image (`test`, `receipt`) requires every byte in
   `[file_offset + used_length, file_offset + capacity)` to be `0xCC` and refuses any
   other byte as `outside-span-changed`. A range with `used_length` 0 is checked across
   its whole capacity. It is never skipped.
4. **Byte identity outside the span.** Every byte outside the declared
   `(range_id, offset, length)` span, or outside the written range, must be identical to
   the prior image. The evaluator proves this with digests over the prefix and suffix
   regions.
5. **Entry addresses do not move.** A range's entry address is fixed for the profile,
   so callers and all later addresses are unaffected by an edit or a write.
6. **References are re-derived, not relaxed.** Every direct branch and call target is
   recomputed from the decoded bytes. Moving an instruction requires the author to
   supply corrected relative displacements. The evaluator never relaxes a branch,
   never relocates, never inserts a trampoline, and never rewrites an edge.
7. **No entry into range interior.** Nothing outside a range may branch to an offset
   that is not listed in `allowed_edges`. Nothing may fall through into `0xCC` padding.
8. **Nothing runs until everything verifies.** The static verifier and the isolated
   guest must both pass before publication, and publication is atomic. When `edit` or
   `write` modifies an authored range whose contract, placement, verifier version,
   profile, target, and ABI are unchanged from the authenticated base revision, the
   verifier checks only the edited range (while still validating catalog placement pins
   that the edited range may call) and reports the checked range IDs in `verified_ranges`.
   Any contract or placement change, including `catalog place`, or any verifier or
   profile change re-verifies every range.
9. **No imperative patch language.** There is no `add_slot`, no spill, no auto-grow,
   no multi-step patch script. One edit is one conditional equal-length replacement, and
   one write is one replacement of a range's bytes and its declared length.
10. **The range table and the revision move together.** A write replaces `project.json` by a
    rename and puts it back when publication refuses, so the table never describes a revision
    the store did not publish. The write sets the schema, the target, the ABI, and the ranges,
    and leaves every other field of the file as it was. The one field it re-derives is a
    `catalog_ranges` record for a range that holds a catalog placement, because that record
    describes the bundle the range pins.
11. **The criteria are frozen, except on the first authored write.** A range that starts from a
    skeleton holds a starter leaf, and the skeleton's `intent.md` and `tests/public.json`
    describe that starter. The first write over the skeleton may replace both, because the
    bytes and the criteria they are accepted against are published in one revision: the
    request names `intent_sha256` and `tests_sha256` beside `leaf_hex`. Every revision records
    the criteria it was accepted against, and a later write that names new criteria is refused
    as `criteria-frozen`. From then on the criteria change with no command, and later
    authoring is `edit`. A working `intent.md` or `tests/public.json` that is not the text the
    accepted revision recorded is refused as `receipt-untrusted`.
12. **The criteria files are written by rename, inside the project.** `intent.md`,
    `tests/`, and `tests/public.json` are written to a fresh file and swapped in by rename, and
    a symbolic link at either name, or a path that resolves outside the project directory, is
    refused as `project-symlink`. A project is untrusted input, so an author's link never sends
    the tool's text to a file the project does not own.

### 9.1 `offset propose`

Read-only. It reports the bytes a length-changing replacement breaks and writes nothing.

An edit replaces bytes with the same number of bytes. A replacement of a different length
moves every instruction after the replaced span, and an encoded relative field then reaches
the wrong place: `jmp rel8`, `jmp rel32`, `jcc rel8`, `jcc rel32`, `call rel32`, and a
`ModRM` RIP-relative `disp32`.

```text
zero offset propose (--project <dir> --range <id> | --file <path>) --at <off> --expected <hex> --new <hex> [--json]
```

- `--at` is an offset in the range's used bytes, or in the hex file's code span. It must be
  an instruction boundary.
- `--expected` is the text the edit replaces. It must be whole instructions, and it must
  match the window byte for byte.
- `--new` is the replacement, of any length. An empty `--new` removes the expected bytes, and an
  empty `--expected` inserts `--new` at `--at`. `delta` is its length minus the length of
  `--expected`.

The command decodes the window twice, with `decodeLeaf` and `crossCheck`, and reports:

- `instructions`, the window as decoded, with the offset each direct transfer reaches.
- `relocated`, one entry per displacement that has to change, with the offset of its bytes,
  its old and new displacement, the target it keeps, and its old and new bytes.
- `proposed_hex`, the window after the edit with every relocated field applied.
- `diff`, a unified diff of the window in 16-byte rows.
- `suggested_edits`, the equal-length edits that apply an equal-length replacement,
  `suggested_commands`, those edits as shell-quoted `zero edit` calls, and `suggested_argv`,
  those same calls as argv arrays that run without a shell.
- `suggested_write`, the arguments a range write takes for a replacement that changes the
  length, the shell-quoted `zero write` call in `suggested_commands`, and its argv array in
  `suggested_argv`. A proposal never applies anything: it reads the range and reports.

The proposed window is decoded and cross-checked again before the command reports it, so a
proposal that does not decode is a refusal. Every refusal exits 1:

- `target-inside-replaced-span`: a transfer or a RIP-relative operand reaches an offset the
  replacement replaces. The replacement decides what is there, and the tool cannot know
  whether the target still exists.
- `rel8-overflow` and `disp32-overflow`: the new displacement does not fit the field. An
  encoding is never widened, because widening it would change the instruction the author
  wrote.
- `unaligned-offset`: `--at` is not an instruction boundary, or it lands in a data span.
- `span-splits-instruction`: `--expected` ends inside an instruction.
- `expected-mismatch`: a byte of `--expected` is not the byte at that offset.
- `offset-out-of-range`: `--at` or the expected span runs past the window.
- `undecodable` and `decoder-disagreement`: the window, or the proposed window, is not a
  sequence both decoders agree on.
- `relocation-unsupported` and `proposal-inconsistent`: the displacement bytes do not reach
  the decoded target, or the proposed window does not keep the targets the window had. Both
  are refusals rather than warnings.

No byte, revision, or receipt changes. The bytes are the author's to supply, and the command
only names them.

## 10. Verification (mandatory on every write)

**Envelope and integrity**

- The pinned envelope matches its recorded digest.
- Segment lengths and permissions match the profile. The stack is not executable.
- The image is byte-identical to the prior revision outside the declared span.
- `test` checks the project against the authenticated receipt of the current revision:
  the receipt must authenticate, and `project.json` must list the same ranges the
  receipt recorded (id, file offset, capacity, used length, and allowed edges, in the
  same order). Any difference is `receipt-untrusted`. The receipt, not a hand-edited
  project file, decides which bytes were verified. `receipt`, `edit`, and `write` refuse
  the same difference, and `checkReceipt` re-derives every range digest from the image, so
  a receipt whose digests do not match the bytes it names is refused. The receipt
  authenticates before its ranges are read: a bad seal or MAC is refused on its own, and
  the range passes only run for a receipt this evaluator signed.
- `test` and `receipt` also hash the working image `app` and compare it with the
  receipt's `app_digest`. An image the revision did not publish is `stale-base`, so a
  receipt is never reported for bytes it never covered.

**Decoding**

- The entire used region decodes with the built-in allowlist decoder **and** a second
  decoder, written separately from the first and compiled into the same binary. A leaf
  is checked in process: no external disassembler runs, and no file is written for it.
- Any disagreement between the two decoders on an instruction boundary, a length, an
  opcode class, or the registers an instruction names (including which byte half of a
  register it names) rejects the candidate. A byte either decoder cannot account for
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
  bit is redundant when it selects, widens, or extends nothing in that instruction. A REX
  prefix with no bit set is redundant unless it renames one of the byte registers the
  instruction names, where `ah` becomes `spl`. A `66` prefix is redundant where the
  operand size does not follow it. A redundant prefix is refused.
- Control flow is proven over the graph, not over instruction order. Every instruction must be reachable from the entry, every branch must land on a decoded instruction start inside the leaf, the graph must be reducible once its back edges are removed, and each loop header may have exactly one back edge.
- When the source is supplied, every branch and call annotation that names a target is compared with the decoded target of the instruction on its line, and the annotation's transfer class is compared with the decoded one. A decoded target that differs from the named one is refused, so a displacement one byte short of its label no longer passes by landing on an earlier instruction. This check runs after the decode, the graph, and the decoder cross-check.
- Instructions are interpreted abstractly with exact operand widths. An 8- or 16-bit increment or add wraps inside its own width, so it can never rank a loop. A `pop` with nothing pushed, or more saved registers than the red zone holds, is refused rather than ignored. A three-operand `imul` multiplies its source by its immediate. A `test` narrower than the register it tests narrows nothing. A register holds one of: a pointer into the input buffer with an offset interval, an exact integer interval with optional bounds relative to the input length, an unmodified entry value of a callee-saved register, or an unknown 64-bit value. A 32-bit write zero-extends, an 8- or 16-bit write onto an unknown value becomes unknown, and a flag fact survives only while no instruction writes one of the registers it names.
- A pointer also carries a joint relation with each counter it moves against: `offset + counter == len + k`, recorded as `k`. The relation is opened where a pointer at one exact offset and a register that still holds the input length are both known, and `k` is moved by every exact constant step either side takes: `inc rdi` moves it by one and `dec rsi` moves it back, so a pointer that walks forward by the same step its counter walks back keeps `k` unchanged. A write that is not a constant step on one of the two, a join whose two paths disagree on `k`, and a widening whose back edge disagrees with the header all drop the relation. Dropping it costs the proof that depended on it. It never stands in for a step that did not happen.
- Signature flags are facts, not guesses. `cmp` and `test` record their exact operands and width. `inc`, `dec`, `and`, `or`, and `xor` record only the zero flag. Every other flag writer clears the fact. A fact also records the byte half it was read at, because `al` and `ah` are different storage: a comparison of one half never stands in for a comparison of the other, at a branch or at the join of two paths. A branch narrows the state using the fact it actually reads, and narrows nothing when the fact is missing, when the width does not fit, or when the comparison is signed over values that could be negative.
- Every loop must satisfy all five conditions, or the leaf is refused as `non-monotone-back-edge`:
  1. exactly one register in the loop body is written exactly once, and it is not `rsp` or `rdi`. The input length register may rank a loop like any other count, and a leaf that counts the length down while walking the pointer is ranked by it.
  2. that write dominates the back edge.
  3. it is `inc`, `dec`, `add`, `sub`, or `lea` with a nonzero constant step no larger than the input limit.
  4. the step cannot wrap or underflow at the write.
  5. on the back edge the counter is a bounded value, which only a guard that compares that counter against the input length, against a constant, or against zero through the zero flag the update itself sets can establish.
- A loop that counts down from a known positive start and repeats on `jnz` or `jne` is bounded by that same guard: the header joins the entry value with the guarded value the back edge delivers, the range it keeps never reaches zero on a pass that repeats the loop, and the counter therefore cannot underflow at its update. The bound reaches only as far as the widening cap the domain holds, so a start past that cap is refused rather than assumed to terminate.
- Memory access has one bounds equation, checked at every access the analysis reaches. RIP-relative and absolute addressing are refused. An input read must go through a register that still holds a pointer into the buffer, must be a read, and must satisfy all of: the lowest offset is at least zero, the highest offset plus the access width stays within the maximum input size, and either that same bound stays within the proven input length or a relation that covers the width places the read there. Two relations can: an index carries `counter <= len - k`, or the pointer itself carries a joint relation with a counter, `offset + counter == len + k`, whose counter still holds at least the width being read. A scan bounded by a constant instead of the input length is rejected.
- Stack access is the frame the routine allocated plus the System V red zone. A `[rsp + disp]` operand names, with no index register, a byte at depth `rspOffset - disp` below the entry `rsp`, where `rspOffset` is how far the current `rsp` sits below it: depth 0 is the return address, and the frame reaches to the deepest allocation the routine has made. An access may touch depths `1` through the frame extent, or the red zone `[rsp - 128, rsp)` below the current `rsp`. Anything above the frame reaches the return address or the caller's frame and is refused. A slot that holds a saved register is refused to both read and write until its `pop`. `push` and `pop` are 8 bytes, may not name `rsp`, and a 16-bit prefixed `push`, `pop`, or `ret` is refused rather than modelled. `push` saves a callee-saved register in `zerolang-leaf-v1`, and any general register in a profile that allows a frame. A whole-eight-byte `mov` stores the value it writes in the slot it covers, so a reload of that slot gives the value back with the bounds it had. A narrower or wider store leaves scratch the result of which is unknown. Saved-register balance is per path: a join must see the same `rsp` depth, the same frame extent, and the same live saved registers, `pop` must restore the register its `push` saved, and every `ret` requires a released frame and every callee-saved register back at its entry value.
- A profile with a local frame, `zerolang-func-v2`, `zerolang-simd-v1`, and `zerolang-module-v1` among them, accepts `sub rsp, imm` and `add rsp, imm` for a positive immediate that is a multiple of eight, up to `maxLocalBytes` of locals and `maxFrameBytes` of frame in total. `add rsp, imm` may not move `rsp` above the registers pushed. A profile whose `maxLocalBytes` is zero, `zerolang-leaf-v1` among them, accepts no explicit frame: `rsp` moves only through `push` and `pop`. Any other write to `rsp` is refused as `stack-imbalance`, including one through a register, an `lea`, or an immediate that is not a multiple of eight.
- A direct `call` to a pinned contract whose `abi.stack_align` is 16 needs the frame and the pushed registers to leave `rsp` on a 16-byte boundary at the call, which is an odd number of eight-byte slots below the return address, and needs the caller's frame plus the return address plus alignment slack plus the callee's cumulative call-chain `abi.stack_bytes` to stay within `maxStackBytes`. Any stack access or call advancing more than one 4096-byte OS stack guard page past the last probed stack depth without probing each intermediate 4096-byte page sequentially fails closed with `stack-imbalance`.
- A direct relative `jmp` whose target falls outside the current range is a cross-range tail call when a call-target table is supplied. It resolves against the same pinned target ranges, entry offsets, and acyclic call graph as `call`. At the tail call site, the stack frame must be balanced (`rsp` back at entry depth, zero live pushes), every callee-saved register must hold its entry value before and after the callee contract, the callee's `abi.stack_bytes` must stay within `maxStackBytes`, all callee parameter preconditions and disjointness pairs must hold, and when the caller has a contract, the callee's side-effect class, clobbers, and return postconditions must satisfy the caller's contract. Conditional branches (`jcc`) never leave the range.
- Bounded direct or mutual recursion on `linux-x86_64` and `linux-aarch64` requires every cycle participant to expose only entry offset `0` and declare `abi.recursion` with matching `max_depth` (`1..64`), optional `frame_bytes`, and either a single non-negative integer parameter `measure_reg` or an interval difference `measure_expr: { op: "sub", hi_reg, lo_reg }`. Every recursive call or tail-call site must prove non-negativity and strict decrease relative to the entry measure (tracked across x86-64 `push`/`pop`/`mov`/`lea`/`dec`/`add`/`sub`/`shr` and AArch64 `stp`/`ldp`/`str`/`ldr`/`mov`/`sub`/`add`/`lsr`, preserving spilled measure slots across non-stack stores only when `bounds.ts` proves the store stays strictly inside a writable non-stack region disjoint from the stack). Direct self-recursion whose recursive call sites all prove floor-halving (`shr`/`lsr` by `k >= 1`) or midpoint halving bounds nested calls logarithmically (`1 + ceil(bits(arg) / k) <= max_depth`, counting the base activation in worst-case stack). Worst-case SCC stack across up to `max_depth` nested calls plus the base activation is computed over the SCC call graph without requiring identical frame sizes across mutually recursive routines, and must fit within both `abi.stack_bytes` and `profile.maxStackBytes`.
- Under `zerolang-simd-v1` and `zerolang-module-v1`, SIMD loads and stores are checked by the same memory-bounds equation at their decoded access width (4, 8, or 16 bytes) against declared contract regions, pinned `rodata`, or the live stack frame. Alignment tracking extends to 64 bytes for strided SIMD loops, and post-fixpoint narrowing retains proven constant loop bounds only after checking that the narrowed states remain a post-fixpoint on every CFG edge.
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
- The guest may issue only `read`, `write`, `exit_group`, and `rt_sigreturn`. Every other
  syscall kills the process. It holds no descriptor beyond stdio.
- The verdict is the host's, not the guest's. The guest runs under `ptrace` from before
  its first instruction, and the outcome, the result in `rax`, and any fault come from
  stops the tracer observes and from the exit status. The only page the guest shares with
  the host holds addresses, and it is read-only before the first guest instruction.
- Limits are enforced from outside the guest: CPU time, address space, stdout and
  stderr sizes, and wall clock.
- The guest runs the public cases, the evaluator's hidden differential cases, and all
  prior unaffected regression cases.
- A catalog case enters its routine through the helper's case mode. `--regs` sets the
  leaf's entry registers, listing `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, `rax`, `r10`, and
  `r11`. A register the list omits keeps the default (the input buffer in `rdi`, its length
  in `rsi`, zero in the rest). `rsp` and `rip` are refused, as is any name the stub does not
  load. `--rw-input` maps the input region writable so a routine with a write parameter can
  store into it, and the default stays read-only. `--dump-input FILE` writes the input
  region back after the run, read by the tracer at the return trap, so a case compares its
  post images. All three are refused for whole-program runs, and `--regs` is refused on an
  AArch64 helper. The built-in AArch64 emulator has no case mode, so a request that names
  any of the three is refused with `case-mode-unsupported` instead of being dropped. A run
  that faults, traps, or times out returns its structured verdict with no post image:
  `inputAfter` is absent because the guest never reached its return trap.
- A failure returns structured JSON: `range_id`, `offset`, `instruction_bytes`,
  `violated_invariant`, the minimized failing input, expected versus actual output,
  and, when a predicted trace was supplied, the first divergent instruction offset with
  the differing registers.

### Whole programs

A leaf is what the verifier accepts. A whole program is a static ELF64 executable, and the
two are different runs with different reports.

- `guest-exec --elf FILE` maps each `PT_LOAD` segment at the address that segment names
  for `ET_EXEC`, or at fixed base `0x60000000` for zero-relocation static PIE `ET_DYN`
  images whose lowest `PT_LOAD` segment starts at image-relative `0`. Nothing is
  translated or relocated. An image that would need relocation or a loader is refused
  before anything runs: `elf-dynamic-base` for non-zero-based `ET_DYN`, `elf-relocation`
  for `SHT_REL`/`SHT_RELA`, `elf-interpreter` for `PT_INTERP`, `elf-dynamic` for
  `PT_DYNAMIC`, `elf-segment-unaligned` when an address would need its bytes slid inside a
  page, `elf-segment-overlap`, `elf-entry` when the entry point is outside an executable
  segment, and `elf-layout` when a segment address is already taken. Each is exit status 2
  and no guest instruction executes.
- A code segment is mapped `PROT_READ|PROT_EXEC` and never written after its bytes are
  copied in. A writable segment is never executable, the stack has a guard page below it,
  and every unmapped page immediately before or after a `PT_LOAD` segment is reserved as a
  `PROT_NONE` `segment-guard` page (faults there classify as `segment-guard-oob`).
- The stack is the one the kernel would build: the argument strings, a 16-byte `AT_RANDOM`
  block, then `argc`, `argv`, an empty environment, and an auxiliary vector naming the
  program headers, the page size, and the entry point. `argv[0]` is always `image`.
- `--fixture-dir DIR` gives the guest one directory to read, read-only, and nothing else.
  Where the host allows a mount inside the namespace, `DIR` is bind-mounted read-only at
  `/fixture` in the guest's empty root, and the ruleset holds a read-only rule for it as
  well. Where the host denies the mount (an unprivileged namespace on Ubuntu 24.04 and
  later denies `CAP_SYS_ADMIN`) and there is no root to enter, the ruleset alone grants
  reading beneath `DIR`, and the guest uses the path the caller gave. The reply names the
  path in `fixture.path` and says which boundary produced it in `fixture.mounted`. A host
  where the mount fails but a root was entered has no path to give the guest, and the run
  is refused with `fixture-unavailable`.
- `--allow-syscalls` names the set the guest may issue, either a profile (`elf-static`,
  `leaf`) or a comma- or space-separated list of names. A name the helper does not know is
  `unknown-syscall`, never a silently dropped entry. Permanently forbidden syscalls are
  always refused fail-closed with `syscall-permanently-forbidden`. With `--elf` the default
  is the `elf-static` profile, and `leaf` is the four syscalls a leaf may use.
- `--grant <core-ext|ipc|threads|fs-rw|net>` opts into extended Linux syscall tiers for verified
  `zero run-elf --project` runs through `resolveExecutionPolicy`, intersecting proved image
  syscalls with the operator-granted tier allowlists. Passing `--fixture-dir`, `--output-dir`,
  or `--net` automatically supplies the corresponding `fs-ro`, `fs-rw`, or `net` grant. On Linux,
  `guest-exec` enforces 64-bit seccomp-BPF argument guards (`native/guest-seccomp-guards.h`)
  across both named profiles and custom lists: non-exec `mmap`/`mprotect`, read-only
  `open`/`openat` returning `EROFS` when no `--output-dir` is mounted, safe
  `fcntl`/`ioctl`/`prctl`/`madvise`/`arch_prctl`/`socket`/`setsockopt` allowlists,
  `AF_UNIX`-only `socketpair`, thread-only `clone`, and self-process `tgkill`.
- `--net <none|loopback|loopback-port=G[:H]>` enables isolated loopback networking inside a
  mandatory `CLONE_NEWNET` namespace (`native/guest-net.h`, always refusing `--allow-no-namespaces`
  with `net-requires-namespaces`). `loopback-port=G[:H]` binds `127.0.0.1:H` (ephemeral when `H=0`
  or omitted) before `unshare`, forks a dedicated Landlock-deny-all minimal-seccomp relay child
  that probes `/proc/self/net/tcp{,6}` for real `TCP_LISTEN` readiness on guest port `G`, emits
  `{"event":"ready","hostPort":H,"guestPort":G,"guestListening":true}` to `--ready-file` (or
  `--ready-fd` when invoking `guest-exec` directly), and relays up to 16 concurrent TCP
  connections to IPv4 `127.0.0.1:G` or IPv6 `[::1]:G`. Inside the guest netns, `guest-exec`
  enforces kernel socket-memory and backlog bounds (`somaxconn = 4`, `tcp_max_syn_backlog = 4`,
  `tcp_abort_on_overflow = 1`, `tcp_rmem`/`tcp_wmem` capped at 16 KiB, `socket` restricted to
  `AF_INET`/`AF_INET6` `SOCK_STREAM`, `setsockopt` trapping `SO_RCVBUF`/`SO_SNDBUF`,
  `RLIMIT_NOFILE` defaulting to `16` and capped at `32`, and delegated cgroup v2 `memory.max`
  accounting when available; when no memory cgroup is attached, the worst-case kernel socket
  buffer memory `fds * (backlog + 2) * 2 * (rmem_max + wmem_max)` is deducted from the guest's
  `RLIMIT_AS` budget and runs whose `--rss-bytes` cannot fit it fail closed with
  `memory-budget-too-small`).
- `--max-fds N` sets the guest `RLIMIT_NOFILE` ceiling (default `8`, clamped `[8, 1024]`;
  under `--net`, defaults to `16` and capped at `32`).
- `--layout <auto|envelope|standalone>` selects ELF project verification layout for `zero run-elf`.
- `elf-static` is `read`, `write`, `writev`, `openat`, `close`, `lseek`, `fstat`, `dup`,
  `dup2`, `dup3`, `fcntl`, `newfstatat`, `getdents64`, `readlinkat`, `mmap`, `munmap`,
  `mprotect`, `brk`, `arch_prctl`, `set_tid_address`, `set_robust_list`, `rseq`,
  `prlimit64`, `getrandom`, `futex`, `rt_sigreturn`, `ioctl`, `exit`, and `exit_group`.
  Its startup half was measured on a statically linked glibc program, which reaches
  `readlinkat`, `brk`, `arch_prctl`, `set_tid_address`, `set_robust_list`, `rseq`,
  `prlimit64`, and `getrandom` before it runs a line the program wrote.
- `--max-code`, `--max-input`, and `--stack-bytes` raise the ceilings a whole program
  needs. The leaf ceilings are unchanged.
- `zero run-elf` verifies the image before it runs it, with the verification `zero verify-elf`
  performs: the same ranges, catalog pins, target, and layout, and the same report. An image the
  verifier refuses is printed as that report and nothing runs. `--project DIR` names the project,
  and a run without it is refused as `no-project` with status 2. The project is never read from
  beside the image, so an image cannot supply the ranges that decide whether it passes.
  `--unverified` runs it anyway, as lab work on bytes the verifier would refuse, and that report
  carries `verified: false`. `--project` and `--unverified` together are a usage error.

### Cross-platform (`xplat`) capability policy and OS isolation boundaries

Portable cores targeting `linux-x86_64`, `linux-aarch64`, `darwin-aarch64`, `darwin-x86_64`,
`win32-x86_64`, and `win32-aarch64` map their declared `allowed_host_slots` (33 active Host ABI
slots) through `resolveXplatCapabilityPolicy` (`src/xplat/capability-policy.ts`):

- **Slot capability tiers:** core slots (`0..7, 9`), extended core (`host_sleep_ns`,
  `host_sys_info`, `host_user_name` -> `core-ext`), poll/multiplexing (`host_poll_create`,
  `host_poll_ctl`, `host_poll_wait` -> `ipc`), read-only filesystem metadata/listing (`host_stat`,
  `host_fstat`, `host_dir_open`, `host_dir_read`, `host_dir_close`, `host_getcwd`, `host_seek` ->
  `fs-ro`), writable filesystem open/mutation (`host_open`, `host_mkdir`, `host_unlink`,
  `host_rename`, `host_link`, `host_utimes`, `host_chmod` -> `fs-rw`), and TCP networking
  (`host_tcp_listen`, `host_tcp_accept`, `host_tcp_connect`, `host_tcp_shutdown` -> `net`).
- **Linux (`seccomp-bpf+landlock+namespaces`):** On `linux-x86_64`,
  `deriveLinuxPortableSyscallAllowlist` derives the exact per-slot syscall allowlist, rejects
  permanently forbidden syscalls, enforces operator grants through `resolveExecutionPolicy` when
  `enforceGrants` is set, and runs the packed ELF inside `guest-exec` with seccomp-BPF, Landlock,
  and unprivileged namespaces. `linux-aarch64` fails closed with `target-policy-unsupported` until
  a verified Linux AArch64 portable shim syscall allowlist exists.
- **macOS (`hardened-runtime+seatbelt` / `hardened-runtime+rlimits-only`):**
  `deriveDarwinSeatbeltOptions` and `buildDarwinSeatbeltProfile` derive a least-privilege
  deny-default Seatbelt profile strictly from `allowed_host_slots` and explicit operator grants:
  unused directory and loopback network allowances are stripped, read-only filesystem slots
  receive `(allow file-read* (subpath "..."))` only (never `file-write*`), and ungranted
  filesystem or network slots under `--sandbox` fail closed with `seatbelt-dir-grant-required`
  or `seatbelt-net-grant-required`. Native macOS execution requires verified cores with
  `CS_ADHOC | CS_RUNTIME` Hardened Runtime signatures and rejects lab-trace / entitlements.
- **Windows (`job-object+acg+force-relocate-no-io-sandbox`):** `guest-exec-win32` enforces a
  non-admin Job Object (memory/time/process limits), Arbitrary Code Guard (ACG / W^X dynamic code
  prohibition), and `FORCE_RELOCATE_IMAGES` (ASLR). These are resource, code-integrity, and
  relocation controls — **not** an OS-level filesystem or network I/O sandbox
  (`enforcesOsIoSandbox: false`). I/O confinement for Windows portable binaries relies on the
  verified host-table ABI seam (`verifyWin32X64AbiSeam` / `verifyWin32Arm64AbiSeam`) and static
  core write-safety (`verifyCore`). Unverified native execution is refused on both macOS and
  Windows.

### Crash triage

- Every reply carries a `regions` table: one record per mapping the guest can touch, with
  `name`, `base`, `size`, `perms` (`r`, `rw`, `rx`, or `none` for a guard page), and the
  `fileOffset` of the region's first byte when it came from a file. A fault is classified
  from the faulting address and that table alone. The classifier never decodes the
  instruction at `rip`.
- The classes are `null-near-deref` (an address below 4096), `input-oob-past-end` (the
  guard page after the input), `input-write-readonly` (inside the read-only input),
  `stack-guard-overflow` (the guard page below the stack), `code-write-wx` (inside a
  readable, executable region), and `unmapped` (no class claims the address). A run that
  did not fault, and a fault from an illegal instruction or an arithmetic exception,
  carry no class.
- A fault records up to 64 bytes from `rsp` as `stackDump`, with the address it read from
  in `stackDumpBase`. The helper reads them with `PTRACE_PEEKDATA` while the guest is
  stopped. A shorter dump means the window ended at an address the guest cannot reach.
- The helper keeps hardware breakpoints in `DR0`-`DR3` through `PTRACE_POKEUSER` and clears
  them before the first guest instruction. `--break-offset` and `--watch-addr` arm up to four
  slots, and a run that names none arms nothing. Every stop names the slot in `DR6`, which the
  parent reads and clears at each `SIGTRAP`, so a guest trap is never taken for a hit. It
  never writes a breakpoint opcode into guest code, and `PTRACE_POKETEXT` does not appear in it.

### Fuzzing

`zero fuzz --elf FILE [--source FILE]` runs one whole static program per case, each time with
different bytes on `stdin`, and reports every distinct fault it reaches. The image bytes never
change, and nothing is assembled, rewritten, or relocated.

- The input sequence is a function of `--seed`, the `--stdin-seed` bytes, and the case index.
  Case 0 is the empty input, case 1 is the seed, and each later case mutates one of them or a
  generated input. A mutation is a bit flip, a byte replacement, an insertion, a deletion, a block
  copy, a run of one byte, a truncation, or a newline insertion, and one that lands on its own
  input is replaced by a bit flip. No case is longer than `--max-input`.
- A case is a crash when its run's `outcome` is `fault`. Every other outcome appears in
  `outcomes` as `{outcome, cases}` and is not a crash. Fuzzing fails closed when no case or at
  most half of cases complete target execution cleanly (`exited` or `returned`), refusing `ok`
  with `fuzz-no-execution` (when 0 cases completed, such as every run dying by `seccomp` or
  `setup`) or `fuzz-insufficient-runs` (when at most half completed) and a diagnostic `message`.
- Crashes are deduplicated by the signal, the `faultClass`, and the image offset of the faulting
  instruction. Each keeps the first input that reached it, shrunk by dropping half the remaining
  bytes, then a quarter, and so on down to one, keeping a drop that reaches the same signal,
  class, and offset. The shrinker spends at most 128 cases per fault, charged to `cases`.
- The faulting instruction's address becomes an image offset through `regions`, the same
  computation `run-elf` uses for `--source`. The offset becomes a line of `--source` through the
  byte map. A fault outside the image has a null `offset`, and one outside the source has a null
  `source`.
- `--fuzz-file NAME` writes each case's input to a fresh file the run may read, and substitutes
  its path for `@FILE@` in `--argv`, or appends the path when no argument holds the placeholder.
  The path is the one the guest must use: `/fixture/NAME` when the run entered a root and mounted
  the directory, and the directory's own path when the host gave the run no root. The run reports
  which boundary it used in `fixture`, and one empty run reads that path before the first case.
- `--source` is read with its rulers as byte offsets. A ruler that skips ahead marks bytes the
  source does not write, and those bytes are zeros. The bytes the source describes are compared
  with the image's own before the first case runs, and the first difference is refused as
  `source-image-mismatch` with the offset, both bytes, and the line. A source longer than the
  image is refused as `source-length-mismatch`, a ruler that moves backwards as
  `ruler-backwards`, and cumulative gaps or total size above 64 MiB as `ruler-gap`.
- The report carries `ok`, `code` (`fuzzed`, `crash`, `fuzz-no-execution`, or
  `fuzz-insufficient-runs`), optional `message` (present when failing closed without a crash),
  `mode`, `file`, `source`, `argv`, `seed`, `iterations`, `cases`, `crashes`, `shrinkCases`,
  `outcomes`, `limits`, `faults`, and `verified: false`. Each `faults` row carries `signal`,
  `signalName`, `faultClass`, `faultRegion`, `offset`, `rip`, `addr`, `source`, `input`,
  `inputLength`, `inputTruncated`, `iteration`, and `occurrences`. `input` is the shrunk input as
  lowercase hex, cut to `--show` bytes, `inputLength` is its whole length, and `iteration` is the
  case that first reached the fault, counting from 1.
- Exit status is 0 when no case faulted and more than half of cases completed target execution
  cleanly, 1 when a case faulted, when too few cases completed target execution, or when the
  source or the image was refused, and 2 when the command or the host could not run.

### The host commands

`zero run-leaf --code FILE` runs one leaf and prints one JSON object.
`trace-leaf` takes the same arguments and adds `--max-steps N`, plus `--predict FILE` for a
predicted trace. `--code` and `--stdin` accept a path, and the `-hex` forms take the bytes inline.
`--target <id>` selects the Linux target architecture (`linux-x86_64` by default, or
`linux-aarch64`). On non-arm64 or non-Linux hosts, `linux-aarch64` leaves and static `EM_AARCH64`
ELF64 images execute in the built-in pure-TypeScript AArch64 emulator with the same JSON contract.
`run-elf --elf FILE` runs one whole static program and prints the same report, with the
whole-program fields below. It verifies the image against a project first, with the same
verifier, ranges, catalog pins, and target `verify-elf` reads, and an image the verifier refuses
is printed as that command prints it and never runs. `--project DIR` names the project, and a
run without it is refused before it starts. `--output-dir DIR` mounts `DIR` read-write at
`/output` (or permits read-write access under `DIR` via Landlock when chroot is unavailable),
raises `RLIMIT_FSIZE` from 0 to 64 MiB for that run, and reports
`output: { path, readOnly: false, mounted }`. `--stdout-cap N` is configurable up to 64 MiB
(default 64 KiB). When an ELF image's `PT_LOAD` segments plus stack exceed `--rss-bytes`,
`run-elf` refuses before execution with `rss-limit-exceeded` naming the required byte count and
`--rss-bytes`.

- Both resolve the guest helper from the evaluator's own installation and fail closed when it is
  missing. Neither looks in the working directory.
- Both verify the bytes before they run them. A leaf the verifier rejects is refused with
  `{"ok":false,"error":"unverified","code":…,"message":…}` and no guest starts. An image the
  verifier rejects is refused with the report `verify-elf` prints for it, and no guest starts.
  `--unverified` is the explicit escape for lab work on rejected bytes, and the report always says
  which happened.
- `--break-offset OFF` and `--watch-addr ADDR:LEN:RW` arm hardware slots, four in all. A fifth,
  an offset outside the executable bytes, or an address a watch window would straddle is refused
  with status 2, as `too-many-debug-slots`, `break-offset-outside-code`, or
  `watch-address-unaligned`. An execute slot stops the guest before its instruction runs and the
  run goes on, so a hit changes neither `outcome` nor `exit`. A watch stops it after the
  instruction that touched the address, so that hit's `offset` names the instruction that follows
  the access. `r` arms the read-or-write watchpoint, because the processor has no watchpoint that
  trips on a read alone. In a leaf run an offset is a code offset, and in a whole-program run it
  is an image offset, the same coordinate as `fault.offset` and `--source`.
- `run-leaf` and `trace-leaf` also accept `--peek <addr:len>` (repeatable up to 16 specs, each at
  most 256 bytes, failing closed with `peek-too-large` and status 2 past 256 bytes),
  `--stack-words <n>` (`0..64` 64-bit words), and `--stack-bytes <n>` (`16384..67108864` bytes).
  Peeks are read-only and never fire watchpoints. They capture at the first hardware stop or fault,
  or before teardown on clean return. Combining `--peek` or `--stack-words` with `--compact` or
  `--case`/`--cases` exits 2.

| Field | Meaning |
| --- | --- |
| `ok` | true only when `outcome` is `returned` or `exited` |
| `outcome` | `returned`, `exited`, `trap`, `fault`, `seccomp`, `timeout`, `cpu-limit`, `step-limit`, or `setup` |
| `result`, `resultDec` | `rax` (x86-64) or `x0` (AArch64) on return, as a 64-bit hex string and as a signed decimal, or `0` in a whole-program run |
| `registers` | Final architectural GPR map captured on leaf return (`outcome === "returned"`), keyed by target register name (`r8`–`r15`, `rdi`, `rsi`, `rbp`, `rbx`, `rdx`, `rax`, `rcx`, `rsp` on `linux-x86_64`; `x0`–`x30`, `sp` on `linux-aarch64`), so catalog tests inspect secondary GPR returns without single-step tracing. Omitted when the run did not return |
| `calls`, `callRegisters` | Present on multi-call (`--calls`) leaf runs: one primary return string per completed call in `calls`, and one final-GPR snapshot per completed call in `callRegisters` |
| `vectors` | 16 (x86-64) or 32 (AArch64) lowercase 32-hex vector register images when `--read-vecs` was requested on a returned leaf run, or `null` |
| `exit` | the guest's own status, or 128 plus the signal that ended it |
| `stdout`, `stderr` | captured bytes, lowercase hex |
| `stdoutTruncated`, `stderrTruncated` | true when a cap stopped the capture |
| `signal`, `signalName` | the signal that ended the guest, or `null` |
| `fault` | `signal`, `code`, `offset` (null outside the leaf), `rip`, `addr`, `registers`, `stackDumpBase`, `stackDump`, or `null` |
| `faultClass`, `faultRegion` | the class of the fault and the region its address fell in, or `null` |
| `mode` | `leaf` or `elf` |
| `entry` | the address the guest was entered at, or `0x0` for the leaf ABI |
| `argv` | the argument vector the guest was given, empty for a leaf |
| `syscalls` | `declared`: the syscall names the run allowed |
| `fixture` | `path`, `readOnly`, and `mounted` for a fixture directory, or `null`. `path` is the path the guest must use, and `mounted` is false when the ruleset is the boundary and `path` is the caller's own |
| `regions` | the region table above |
| `hwBreakpoints` | how many hardware breakpoint slots were armed, or 0 when none were named |
| `hwSlots` | the armed slots in the order they were named: `slot`, `kind` (`execute`, `write`, or `read-write`), `addr`, `len`, the `offset` an execute slot was named by, and `hits` |
| `hwHits` | every stop a slot took, in order: `slot`, `kind`, `hit`, `rip`, `addr`, `offset`, `dr6`, and `source` (the source JSON of §7 for `offset`, or `null`), or `[]` when there were none |
| `hwHitsTruncated` | true when a slot stopped more times than `hwHits` names. The count in `hits` is still exact |
| `peeks` | read-only memory peek results (`addr`, `requested`, `bytesHex`) for `--peek` on `run-leaf` and `trace-leaf`, or `[]` when none were requested |
| `stackWords` | 64-bit hex stack words captured for `--stack-words` on `run-leaf` and `trace-leaf`, or `[]` when none were requested |
| `isolation` | `seccomp` and `namespaces`: what the guest actually received |
| `addresses` | `code`, `input`, and `stackTop`: where the leaf, its input, and its stack were mapped. In a whole-program run `code` is `0x0` and `regions` names the segments |
| `limits` | the ceilings the helper enforced: `timeoutMs`, `cpuMs`, `rssBytes`, `stdoutCap`, `stderrCap`, `maxCodeBytes`, `maxInputBytes`, `stackBytes` |
| `steps`, `trace` | one entry per executed instruction, with `offset`, `rax`, `rdi`, `rsi`, `rcx`, `rdx`, `r8` to `r11`, and `rflags` on `linux-x86_64`, or `offset`, `x0` to `x7`, `sp`, and `nzcv` on `linux-aarch64`, or `0` and `[]` when the run was not traced |
| `diff` | the first divergence from a prediction: `ok`, `steps`, `index`, `reason`, `offset`, `field`, `predicted`, `actual` |
| `source` | the source JSON of §7 for the faulting or refused offset, or `null` |
| `verified` | whether the verifier accepted these bytes in this call |
| `wallUs` | wall clock in microseconds, or 0 unless `--timings` is given |

Exit status is 0 for `returned` and `exited` with no prediction or a matching one, 1 for any other
outcome, for a refused leaf, or when a supplied prediction diverges even though the run itself
succeeded, and 2 when the command itself could not run. `diff` carries the divergence in that case.
The JSON is printed in every case.

## 12. Verified routine catalog

A catalog entry is an immutable, versioned bundle organized one folder per area under
`catalog/<area>/<name>@<version>/`, with ONE unified root `manifest.json`
(`zerolang-manifest-v3`) containing a per-architecture section (`arches.<arch>`) with each
architecture's full contract, code/file SHA-256 seals, `bundle_digest`, and `tests_digest`.
Shared arch-neutral files (`intent.md`, `spec.json`, `tests/public.json`) sit at the bundle root,
while per-architecture folders (`x86_64/`, `arm64/`, `wasm32/`, `wasm64/`) hold only minimal
per-arch files (`code.hex`, optional `rodata.hex`, optional `proof.json`, and optional
`tests/public.json` override when test schemas differ):

```text
catalog/<area>/<name>@<version>/
  manifest.json                   # ONE root manifest (zerolang-manifest-v3) with arches.{x86_64,arm64,wasm32,wasm64}
  intent.md                       # shared prose intent
  spec.json                       # optional shared portable functional spec
  tests/public.json               # shared literal test cases
  <arch>/                         # x86_64, arm64, wasm32, or wasm64 (flat per-arch files only)
    code.hex                      # instruction-framed hex source of machine-code bytes
    rodata.hex                    # optional read-only constant bytes in hex
    proof.json                    # optional per-architecture proof hints
    tests/public.json             # optional per-arch override (e.g. zerolang-wasm-cases-v1)
```

Top-level architecture-suffixed folders (`catalog/*-arm64`, `catalog/*-wasm`), architecture
folders directly under an area (`catalog/<area>/{x86_64,arm64,wasm32,wasm64}/`), and `aarch64`
folder names (use `arm64` uniformly) are forbidden. Existing bundle IDs (`<area>/<name>`,
`<area>-arm64/<name>`, `<area>-wasm/<name>`) continue to resolve automatically to
`catalog/<area>/<name>@<version>/<arch>/`.

- Versions start at `0.0.0`. A new version of a routine is a patch bump: `0.0.1`, `0.0.2`, and so on.
- Catalog `code.hex` files keep intent section headers (such as `; === ... ===`) and omit
  per-instruction assembly comments. Use `zero disassemble` to inspect decoded instructions from the
  bytes.
- Three places carry the version, and they hold the same string: the directory name, `version` in
  `contract.json`, and `version` in `manifest.json`.
- `manifest.json` lists a SHA-256 digest for each file in the bundle. The artifact seal,
  `bundle_digest`, covers every file except the test fixtures under `tests/`: it binds the
  code, the rodata, `contract.json`, and `intent.md`, which is what a caller's receipt pins.
  Existing `zerolang-manifest-v1` bundles (`@0.0.0`) have implicit `kind: "routine"` and hash
  the sealed `<path> <sha256>\n` lines sorted by path. `zerolang-manifest-v2` adds a required
  `kind` field (`"routine"`, `"set"`, `"data"`, or `"program"`), prepends `kind <value>\n` before
  the sorted sealed lines in `bundle_digest`, and accepts the unified anatomy layout:
  `intent.md`, `spec.json` / `specs/<name>.spec.json` / `specs/(x86_64|aarch64|arm64|wasm32|wasm64)/<name>.spec.json`, `contract.json` / `contracts/<name>.json`,
  `src/(x86_64|aarch64|wasm32)/<name>.hex`, `proof/(x86_64|aarch64|wasm32)/<name>.proof.json`,
  and `tests/public.json` (with optional author scripts `tests/*.test.ts`, `tests/test_*.py` run via
  `zero test --scripts` using fixed `node --test` and `pytest`/`python3 -m unittest` dispatch).
  Author test scripts never grade evaluator receipts. A new version is a new bundle with new digests.
- Test fixtures carry their own digest, `tests_digest`: the SHA-256 of the sorted
  `tests/… <sha256>\n` lines. A bundle that lists a test fixture must record `tests_digest`, and a
  bundle with no test fixture must not. Migrating or adding a case file changes `tests_digest`
  only. Changing code, rodata, `contract.json`, `intent.md`, or a convention or proof card changes
  `bundle_digest`, because those files are sealed. The two digests are checked separately, so a
  bundle whose artifact bytes changed can never keep an old seal by touching tests alone.
- `zerolang-catalog-cases-v2` public case files allow per-buffer images up to `MAX_BUFFER_BYTES`
  (`1 MiB`, bounded across the file by `MAX_PLANNED_BYTES = 8 MiB` and `MAX_DECODE_BYTES = 1 MiB`)
  and inspect secondary GPR returns from `guest-exec`'s returned `registers` / `callRegisters`
  snapshots without enabling per-instruction `--trace` (avoiding the 65,536-step trace cap).
- `zerolang-wasm-cases-v1` public case files accept single-step (`args` + `expected` /
  `expected_trap`), multi-step (`steps`, with optional per-step `mem_writes` and `mem_checks`,
  including shared-memory persistence across steps), and cooperative multi-thread (`threads`,
  requiring imported shared linear memory and bounded by `MAX_WASM_THREADS_PER_CASE = 16`,
  `MAX_WASM_STEPS_PER_CASE = 64`, and `MAX_WASM_TOTAL_STEPS = 512`) cases. `expected` accepts
  a single typed value string, `null` or `[]` for `void` (0 results), an array of up to 16
  typed values for multi-value returns (with exact arity checking), or a float/SIMD tolerance
  object `{ value, tolerance, lane_type? }` (failing closed on `NaN` and finite-vs-non-finite
  mismatches); `mem_checks` entries likewise accept optional `tolerance` and `lane_type`
  (`"f32"` or `"f64"`). `expected_trap` names a WebAssembly `TrapKind` and is mutually exclusive
  with `expected`; suite fuel or wall-clock exhaustion never satisfies `expected_trap`.
- The bundle holds bytes only: no source language and no compiled C stub.
- The address book records `<name>@<semver>` with its SHA-256 digest and the pinned
  image-relative address it occupies in a profile.
- Integer parameters and returns carry `min` and `max` bounds. `max` is an exact safe
  integer or one of `"profile.max_input_bytes"`, `"profile.max_copy_bytes"`,
  `"profile.max_tracked"`, or `"profile.max_u64"`. `"profile.max_u64"` is the full
  unsigned 64-bit range and is valid only on a 64-bit unsigned declaration. The caller's
  tracked interval domain cannot represent it, so a call site holds that value unknown
  and never derives a narrower bound than the contract states. A declared return bound
  wider than the tracked integer domain leaves the return unknown, and only the parameter
  a contract names as `max_param` can bound it.
- A program embeds only the routines it needs, directly as bytes in read-only `RX`
  ranges recorded by digest in the receipt. There is no linker, relocator, or hidden
  runtime.
- Adding or upgrading a routine creates a new baseline profile. It is never an
  implicit patch to an existing one.
- A placed bundle is never rewritten in place. A replacement that changes a range's length
  is the author's bytes to supply, and `offset propose` reports the displacements that have
  to move with it.
- A bundle enters a program only through `zero catalog place --project <dir> (--bundle <dir> |
  --id <domain/name[@ver]>) --range <id>`. The command validates and statically verifies the
  bundle, decodes its sealed hex source verbatim into the range, pads the rest of the capacity with
  `0xCC`, sets the range's `used_length` to the bundle's `code_bytes`, returns the placed range
  offset and compact callee ABI (`offset`, `summary`, `params`, `returns`, `clobbers`), and
  publishes a revision whose range
  table and receipt record the bundle's `id`, `version`, and `bundle_digest`. `project.json`
  then carries one `catalog_ranges` record for that range, which is the list `verify-elf`
  reads. The range is in both the range table, which records the pin, and `catalog_ranges`,
  which carries the contract facts. `verify-elf` verifies it once, as a catalog range, and
  refuses the image as `elf-region` when the two records describe different offsets,
  capacities, or lengths.
- A range that holds a placement is the bundle's, byte for byte. `edit` and `write` cannot
  replace its bytes: the range's digest would no longer match the contract the project pins.
  `catalog-digest-mismatch` reports that, and it reports a length or digest disagreement the
  same way.
- The contract a caller is held to comes from the catalog entry the pin names, never from
  `project.json`. A project file that adds, drops, or repins a placement is
  `receipt-untrusted`, because the authenticated receipt decided which bundles the revision
  carried. A project with no published revision that names a placement is
  `placement-untrusted`: bytes that match the catalog show the bundle was copied, never that
  this project's revision carried it.
- A range the leaf ABI enters stands under that ABI: one read-only input buffer in the
  pointer register, its length in the length register, and the result in the result register.
  `test` refuses a placed range as the entry when the bundle's contract asks for more than
  that, with `contract-precondition-failed`, because matching the bundle's bytes does not
  establish a precondition the entry never provides.
- A range whose placement is recorded resolves `call rel32` for every other range of the
  same project: the callee's entry is the placement's `file_offset`, its allowed entries are
  the contract's `allowed_entry_offsets`, and the call-site obligations are the contract's.
  A placement the catalog no longer holds is `bundle-unknown`.
- Benchmarks charge catalog bytes to executable size, and report model-authored bytes
  separately from unchanged catalog bytes.

`zero catalog search` and `zero catalog show` read a bundle's metadata without trusting it:
every bundle a search returns, and the bundle a show reports, is revalidated against its
sealed digests first, so a tampered bundle is `catalog-digest-mismatch` rather than a match.
A bundle whose routine source is not the one the verifier would read has no advertised
`source_hex` at all, because a copy of it would name bytes nothing verified.

`zero catalog show --out <file>` copies the routine source the bundle verifier approves,
byte for byte, from the same in-memory copy it verifies. It refuses a bundle that seals more
than one candidate source for its target (`contract-violation`), a destination that is a
symlink, a directory, or another non-file, and a destination inside the bundle it reads
(`usage`). The copy is staged as a fresh file opened `O_CREAT|O_EXCL|O_NOFOLLOW` in the
destination directory, checked as a regular file by its descriptor, and renamed over the
destination, so no write is ever redirected through a link planted at the destination name.

### 12.1 `catalog verify`

`zero catalog verify --dir <bundle-dir>` runs the bundle verifier and then the bundle's
public cases. The verifier reads the bytes itself and checks the contract. The cases run in
the isolated guest, which gives a routine one read-only buffer in `rdi`, its length in
`rsi`, and zero in `rax`, `rcx`, `rdx`, and `r8` to `r11`.

- A case runs only when the bundle's contract declares that shape and the case's fields map
  onto it. The mapping is per bundle and explicit, so a bundle with no mapping runs nothing.
- A case that runs and disagrees with its expectation is `case-failed`, and the run exits 1.
- A case the ABI cannot decide is reported as skipped with its reason, never as a pass.
- A host without the isolation helper runs no case and says so. The static verdict stands.

### 12.2 Contract-driven verification

A routine is verified twice from the same engine: `verifyLeaf` takes an optional
`RoutineContract`, and `zero catalog verify` binds a bundle's own `contract.json`
through it. The contract decides the entry state and what every `ret` must leave behind.

- Each pointer parameter starts at offset 0 of one region. A write parameter binds to the
  first region it names that the profile does not keep read-only. `buf` and `rodata` are
  read-only, so a write parameter that names only those is refused.
- A pointer parameter's `span_bytes` is its region's length. `SpanExpr` accepts `const`,
  `param`, `add`, `sub`, `mul`, and the monotone non-decreasing operators `div_const`
  (`divisor` in `[1, 0xffffffff]`), `shr_const` (`shift` in `[0, 52]`), `min`, `max`, and
  `align_up` (power-of-two `align` in `[1, 65536]`). A span written as `param R` makes `R`
  the length variable: guards on `R` move the region's bounds, and an offset the analysis
  proves as a relation to `R` is checked against them. A span written as a constant is a
  fixed length. One routine may name several length variables, but a pointer measured by a
  variable other than the length variable bounds an access only where the state proves that
  variable equal to the length variable.
- An access through a pointer must fit the span of its region. The proof is either the
  interval alone (the whole access lies below the region's smallest length) or an upper
  relation to the length variable (`offset + width <= R`). A strided loop proves the
  second through the alignment it establishes: `and r9,-8` makes the trip count a
  multiple of eight, and a counter stepped by eight from zero stays a multiple of eight,
  so `counter < r9` is `counter + 8 <= r9 <= R`.
- A RIP-relative or AArch64 PC-relative (`adr`, `adrp [+ add]`, `ldr` literal) operand may
  only read a pinned constant segment: `rodata` must be declared, the access must be a
  read, and `target` plus `width` must land inside `[rodata_base, rodata_base + rodata.bytes)`
  where `rodata_base` is `rodata.pc_rel_offset` when specified or the code length rounded
  up to `rodata.align`. In `catalog verify`, PC-relative `rodata` addressing and certified
  intra-routine constant jump tables (`discoverJumpTables` + post-flow dominance and index
  bound verification) require an explicit `rodata.pc_rel_offset` (aligned to `rodata.align`,
  disjoint from `[0, code_bytes)`) backed by sealed `rodata.hex` bytes; `place` and project
  verification fail closed unless the placed image holds those exact SHA-256-sealed bytes
  at `code_va + pc_rel_offset` in a non-writable, non-executable (`PF_R`) segment (with
  4 KiB code page alignment for AArch64 `adrp`). Fixed-slot closures (`zerolang-closure-v1`)
  require every slot declaring `rodata` to seal `rodata_hex` and specify a fixed placement
  (`rodata_va` or `rodata.pc_rel_offset`, agreeing when both are given, disjoint from closure
  code and conflicting slot rodata) to enable sealed PC-relative `rodata` and certified
  intra-slot jump tables in `verifyClosureBundle`. A RIP-relative store, a load with no segment
  declared, an uncertified indirect jump, or a target outside the segment is refused.
- At every `ret`, each declared return must hold: an integer return (unsigned or signed
  interval) inside its declared range and `max_param` bound, a pointer return in its
  declared region and span, and an alias return still pointing where the parameter it
  aliases points. A nullable pointer return may hold the null pointer.
- At every `ret`, every non-parameter general-purpose register listed in `abi.preserves`
  must hold its entry value (either untouched or saved on the stack and restored before
  exit); preserved parameter registers, `flags`, and vector registers in `abi.preserves`
  may not be written; and every other general-purpose register the body writes must be
  declared in `abi.clobbers` or `abi.returns`.
- Scalar and pointer parameters past the ABI register arguments may be declared at
  8-byte-aligned caller-stack slots (`stack:+<disp>` or `stack_u64:+<disp>`, with
  `disp >= 8` on x86-64 so the return-address slot remains unwaivably forbidden, and
  `disp >= 0` on AArch64), which are mapped onto read-only initialized slots of the
  caller-stack window.
- Signed integer parameters with `min < 0` at 32-bit or 64-bit width within the tracked
  signed domain are initialized as signed intervals (wider 64-bit or sub-32-bit signed
  parameters start unconstrained), and signed interval returns are range-checked against
  their declared `[min, max]` and `max_param`. The domain does not track arbitrary heap
  memory contents, so a returned pointer loaded from non-stack memory rather than derived
  from a parameter has no proven region and is refused.

## 13. Failure vocabulary

A rejected transaction reports one of these, plus `offset` and `bytesHex` where they
apply:

`stale-base`, `range-unknown`, `expected-mismatch`, `capacity-overflow`,
`envelope-mismatch`, `outside-span-changed`, `undecodable`, `decoder-disagreement`,
`opcode-not-allowed`, `overlapping-instruction`, `edge-out-of-range`,
`edge-into-trap`, `entry-into-interior`, `unreachable-instruction`, `missing-bound-guard`,
`unproven-indirect-jump`, `jump-table-unbounded`, `jump-table-not-ro`,
`recursion-unbounded`, `recursion-depth-exceeded`,
`invalid-recursion-spec`, `recursive-branching-multiplicity`,
`recursion-measure-not-decreasing`, `recursion-entry-unbounded`,
`recursion-work-exceeded`,
`contract-inference-failed`,
`non-monotone-back-edge`, `stack-imbalance`, `illegal-memory-access`,
`hidden-vector-mismatch`, `receipt-untrusted`, `app-symlink`, `guest-fault`,
`limit-exceeded`, `ruler-mismatch`, `branch-target-mismatch`, `branch-kind-mismatch`,
`label-unknown`, `label-duplicate`, `unaligned-offset`, `span-splits-instruction`,
`offset-out-of-range`, `target-inside-replaced-span`, `rel8-overflow`,
`disp32-overflow`, `relocation-unsupported`, `proposal-inconsistent`,
`catalog-digest-mismatch`, `catalog-unavailable`, `range-occupied`, `bundle-unknown`, `case-failed`,
`elf-guard-gap`, `elf-cet`, `elf-relocation`, `exception-unapproved`, `exception-stale`,
`exception-unused`, `exception-unnecessary`, `exception-span-too-large`,
`exception-budget-exceeded`, `exception-invalid`, `image-truncated`,
`profile-verify-only`, `decoder-missing-align`, `unaligned-memory-access`,
`elf-isa-profile-violation`, `elf-isa-note-missing`, `elf-missing-cpu-gate`,
`cpu-feature-missing`, `cpu-scan-undecodable`,
`checked-linking-failed`, `linking-budget-exceeded`, `stack-budget-exceeded`.

## 14. Proof receipt layout bindings (`zerolang-proof-receipt-v2`)

Every `zerolang-proof-receipt-v2` JSON payload emitted by `zero prove`
records six layout and constant-data binding fields alongside `code_sha256`, `contract_sha256`,
`spec_sha256`, `hints_sha256`, and `vc_set_sha256`:

- `code_va`: virtual address of the proven code range when bound to an ELF placement, or `null` for standalone hex proofs.
- `rodata_va`: virtual address of the pinned constant segment when bound to an ELF placement, or `null`.
- `rodata_offset`: aligned byte offset of the constant segment relative to code offset 0 when a contract declares `rodata`, or `null`.
- `rodata_bytes`: declared byte length of `rodata`, or `null`.
- `rodata_sha256`: SHA-256 digest of the pinned `rodata` bytes, or `null`.
- `elf_segment_align`: minimum segment alignment (in bytes) required to preserve `rodata` and aligned vector loads, or `null`.
- `subject`: `{ image_sha256, slice_offset, slice_length, wasm_func_index, fragment_exits }` binding the proved bytes uniformly across `linux-x86_64`, `linux-aarch64`, `wasm32`, and `wasm64`.
- `path_coverage`: `{ mode: "routine-only" | "entry-witness", feasible_insns, feasible_arms, infeasible_arms, unknown_arms }`. Per-arm credit requires entry-reachable witnesses from the declared entry under `requires` (never cutpoint over-approximation SAT), and `infeasible_arms` requires an unweakened UNSAT proof.
- `solver_binary_sha256` and `solver_trusted`: SHA-256 digest of the solver binary. `solver_trusted` is `true` only when resolved via absolute path and pinned SHA-256 from evaluator-owned `ZEROLANG_SOLVER_CONFIG` or `~/.zerolang/solvers.json`, and `false` for bare `PATH` lookups.
- `seal`: evaluator HMAC-SHA256 (`hmac-sha256:<64 hex>`) binding receipt fields including the full `side_channel` object (`model`, `constant_time`, `secret_erasure`, `declassified`, table digests, and erasure counts), `subject`, `path_coverage`, `solver_binary_sha256`, `solver_trusted`, `rlimit`, and any WebAssembly Threads receipt fields, or `null` when unsealed.

Receipts emitted by WebAssembly Threads lowerings (`lowering: "wasm32-threads-v1"` or
`"wasm64-threads-v1"`) additionally require eight closed-key fields: `concurrency_model`
(`"single-thread-atomics"` or `"interference-havoc"`), `shared_memory` (`false` under
`"single-thread-atomics"`, boolean under `"interference-havoc"`), `atomics_count` (integer >= 0),
`proof_scope` (`"post-instantiation-invocation"`), `blocking_context` (`"main" | "worker"`),
`entry_abi_granted` (`boolean`), `ptr_align` (`1 | 2 | 4 | 8 | 16`), and
`host_memory_model_unverified` (`true`). All eight fields are bound into the proof cache key and forbidden on
legacy lowerings (`x64-ir-v1`, `arm64-v1`, `wasm32-v1`, `wasm64-v1`). Default `single-thread-atomics`
proving and all `--mode side-channel` constant-time checks refuse shared-memory modules. Opt-in
`--concurrency-model interference-havoc` proves shared-memory trap-safety only.
`--mode side-channel` (`wasm32-threads-ct-v1`, `wasm64-threads-ct-v1`) certificates apply strictly
to unshared linear-memory modules and unconditionally refuse shared-memory modules
(`prove-shared-memory-unsupported` / `ct-shared-memory-unsupported`).

An approved exception waives only the violation at the instruction it covers. `zero verify`
keeps checking the rest of the range, so a violation the exception does not cover is
reported and fails the range, and a range whose every violation is covered reports
`waived` with the exceptions that waived them.

`zero verify` also accepts `--jobs <N|auto>` (default `1`; `N` in `1..32` or `auto`) to
verify independent non-waived authored ranges and placed catalog bundles across worker
threads (clamping to `1` thread on single-core hosts). The parent retains a private copy of
`app`, checks a post-join SHA-256 of the shared input buffer, and falls back to sequential
verification on any refusal, worker failure, timeout, or integrity mismatch so results match
`--jobs 1` byte-for-byte.

A range is analyzed once. The spans its exceptions cover are indexed before that pass and
looked up as the pass reaches each instruction, so the number of exceptions does not
multiply the number of analyses. A span waives a violation only when it covers the whole
violating instruction, and a ledger whose spans would take more lookups than the pass
budgets is refused as `exception-budget-exceeded`.

The four source codes carry `sourceLine`, `intendedLabel` (the name as written),
`intendedOffset` (the offset it resolves to, null when it resolves to none), and
`actualTarget` (the target the decoded instruction reaches). Offsets are in the ruler's
notation.

An unknown or ambiguous condition maps to `undecodable` or `envelope-mismatch` as
appropriate. It never maps to success.

## 15. Machine-code coverage maps and raw counters (experimental, `zerolang-covmap-v1`, `zerolang-covraw-v1`)

Coverage denominators come strictly from verified executable spans (`verifyElf`, `verifyLeaf`,
or `verifyWasmModuleLeaf` across all defined functions in a WebAssembly module). Author
comments (`data:` markers and local labels) never shrink executable denominators or invent
routines. When `--source` is supplied, its bytes must match the verified span byte-for-byte
(`cov-source-mismatch`), and any `data:` marker overlapping verified executable bytes is
refused as `cov-source-contradiction`. Targets with zero verified executable instructions are
refused as `cov-empty-target`.

- `zerolang-covmap-v1` records `target`, `project`, `image_sha256`, `map_digest`,
  `selector_mode` (`"distinct-arcs"` on native targets, `"selector-arms"` on WebAssembly), and
  verified routines (`insns`, `branches` with gapless per-line `line_block_id`, and `lines`).
  WebAssembly structural delimiters (`block`, `loop`, `else`, `end`) are excluded consistently
  from instruction, byte, and line counts, and primary and interpreter decoders must agree on
  every offset (`cov-decoder-mismatch`).
- `zerolang-covraw-v1` records `provenance` (`"direct"` or `"script"`), `subject` (`target`,
  `image_sha256`, `slice_offset`, `slice_length`, `wasm_func_index`, `map_digest`,
  `selector_mode`, `exclusions_digest`), deterministic content-derived `run_id`, sorted
  `constituent_run_ids`, `manifest` (`tests_digest`, case and shard counts, completion,
  truncation, saturation, `tool_version`, `backend`), separate `test_hits` and `fuzz_hits`
  tables (`entries`, `insns`, `branches`), `checked_sums`, and an optional evaluator HMAC
  `seal` (`hmac-sha256` keyed by the external evaluator key). All counts saturate at
  `2^53 - 1` (`9007199254740991`).
- `guest-exec --code FILE --coverage [--max-coverage-steps N]` and
  `guest-exec --elf FILE --coverage [--max-coverage-steps N]` (on Linux `x86_64` and native
  Linux `aarch64`) single-step verified leaf or whole-ELF executable segments under `ptrace`
  with a deterministic step budget (default `1_000_000`, cap `100_000_000`), recording compact
  `[offset, hits]` instruction counts and sorted `[from, to, hits]` transitions saturated at
  `2^53 - 1` (`9007199254740991`), and emit
  `"coverage": { "steps", "truncated", "saturated", "insns", "edges" }` in the JSON reply
  only when `--coverage` is requested. A step-budget stop reports `"outcome": "step-limit"`
  and `"truncated": true`, which `zero test --coverage` refuses as `cov-truncated`.
- When `ZERO_COVERAGE_DIR` is set during verified `zero run-elf --project <dir>` (including
  `zero test --scripts --coverage` on Linux with `guest-exec`, which flushes staged counters
  strictly via descriptor-anchored `openat`/`unlinkat` and fails closed with
  `cov-backend-unavailable` when the helper is absent), unsealed `provenance: "script"` counter
  files are written into that directory without exposing the evaluator key. Script counters are
  refused by default (`cov-script-untrusted`), never pass `--require-sealed`
  (`cov-untrusted-evidence`), and require explicit `--allow-script-counters` for non-gate
  inspection.
- `zero mcp` registers read-only `zero_coverage_report` and `zero_coverage_show` only (no
  file-writing coverage subcommands or `--coverage` on `zero_test`).
- `zero test --project <dir> --coverage [--coverage-dir <dir>]` and
  `zero fuzz --project <dir> --coverage [--coverage-dir <dir>]` collect out-of-band counters
  inside the same engine that judges the run, committing counters only for passing test cases
  or completed non-crashing fuzz cases (excluding probes, shrink retries, and limit-stopped
  runs), sealing direct counters with the external evaluator key, and writing deterministic
  content-addressed `<run_id_prefix>.covraw.json` files. When the target runs on an engine
  whose coverage backend is not yet available, the command exits 2 with
  `cov-backend-unavailable`.
- `zero coverage report --project <dir> --counters <file-or-dir>... [--scope authored|all] [--format json|summary] [--gate-require-passing-tests] [--min <pct>] [--min-bytes <pct>] [--min-insns <pct>] [--min-branches <pct>] [--min-routines <pct>] [--min-lines <pct>] [--max-excluded <pct>] [--exclusions <path>] [--exclusions-policy <path>]`
  (and the one-step shorthand `zero coverage --project <dir>`) merges verified counters,
  checks `tests_digest` against the project's live test suite, evaluates CI gates using exact
  integer basis-point math (`covered * 10000 >= thresholdBp * total`, failing closed on
  `cov-below-min`, `cov-empty-metric`, or `cov-exclusion-budget-exceeded` while still emitting
  the report), and validates optional byte- and CFG-pinned `coverage-exclusions.json`
  (`zerolang-coverage-exclusions-v1`, max 64 bytes per span, `max_exclusions <= 256`, failing
  closed on `cov-exclusion-drift`, `cov-exclusion-executed`, or `cov-exclusion-policy-mismatch`).
- `zero coverage show --project <dir> --counters <file-or-dir>... [--only-uncovered] [--context N]`
  renders an annotated hex listing marking uncovered executable lines with `#####`,
  non-executable lines with `-`, and inline branch taken/fallthrough counts.
- `zero coverage (report|show|export)` with `--with-proofs` or `--proof`
  overlays verified `zerolang-proof-receipt-v2` attestations (`--proof`, `--spec`, `--min-proved`,
  `--min-covered`, `--proved-out`) onto machine-code coverage maps. Gate-grade `proved` status
  requires `solver_trusted: true` (evaluator-owned solver config, never bare `PATH`), a valid
  non-cached evaluator HMAC `seal`, functional `PROVED`/`FUNCTIONAL_PROVED` verdict with complete
  VCs (never `smt-only`, `SIDE_CHANNEL_PROVED` metadata-only), exact `--spec` digest match, and
  exact subject match (`image_sha256`, `slice_offset`, `slice_length`, `wasm_func_index`, stopping
  at `fragment_exits`). Active `--min-proved` / `--min-covered` gates require sealed,
  untruncated, complete counters (`all_cases_passed: true`, `complete: true`, `truncated: false`,
  and `completed_cases >= expected_cases`), failing closed with `cov-truncated` or `cov-incomplete`.
  Proof LCOV exports write a separate physical `proved.info` (`TN:proved`)
  with `-` for `infeasible-under-spec` arms (kept in the denominator).
- `zero coverage export --project <dir> --counters <file-or-dir>... --format lcov|cobertura|json -o <path> [--listing-dir <dir>]`
  writes an LCOV 2.0 tracefile (`TN:tested` with real dynamic counts, real `.hex` listing files
  in `--listing-dir`, LCOV 2.0 `FN:<start>,<end>,<name>`, gapless 0-based per-line `BRDA` block
  IDs, `-` for unevaluated branches and `0` for reached untaken arms, and a `DA` line for every
  `BRDA` line. A `DA` count is the highest count of the counted instructions on its line, so a
  function that is hit always has at least one hit line), a Cobertura (`coverage-04.dtd`) XML
  file, or `zerolang-coverage-v1` JSON.
- Leaf project test cases in `tests/public.json` accept decimal integer `stdout` strings
  across the full 64-bit signed (`-9223372036854775808..9223372036854775807`) and 64-bit
  unsigned (`0..18446744073709551615`) ranges, matched bit-for-bit against the 64-bit return
  register (`rax` / `x0`). Values outside `[-2^63, 2^64 - 1]` or non-decimal strings fail
  closed as `case-failed`.
- `zero index --file <path> [--target <id>] [--base <offset>] --raw [--limit <n>]` runs the same
  full decode and cross-check as `zero index`, emitting a plain-text routine table
  (`<startLine>-<endLine> <bytes> <name>`, default limit 200, max 2000). `--limit` without `--raw`
  exits 2.
- `zero search --file <path> [filters...] [--limit <n>] [--context <n>] --raw` emits plain-text
  line-numbered matches (`<line>: [<routine>] <text>`) with optional indented context lines.
- `zero verify-leaf`, `zero verify`, `zero run-leaf`, `zero run-elf`, `zero lint`, and
  `zero lint-offsets` accept `--compact` to emit single-line summary JSON with the same
  exit status (`0`, `1`, or `2`) and unchanged verification/execution semantics:
  - `verify-leaf --compact` emits `{ ok, code, bytes, profile, instructions[, elf_symbol] }` on
    pass and `{ ok, code, message, offset, bytesHex, violatedInvariant[, source][, elf_symbol] }`
    on refusal.
  - `verify --compact` emits `{ ok, code, project, target, abi, ranges, cached_ranges, verified_ranges }`
    (with `{ range_id, kind, ok, bytes, cached }` per range) on pass, and
    `{ ok, code, message, project, failed_ranges, elf_error, lint_problems }` (up to 10 lint problems)
    on refusal.
  - `run-leaf --compact` emits `{ ok, outcome, result, resultDec, exit, verified[, elf_symbol] }`
    on pass, and `{ ok, outcome, result, resultDec, exit, signal, signalName, faultClass, faultRegion, faultOffset, source, verified }`
    on failure. Combining `--compact` with `--break-offset`, `--watch-addr`, `--predict`, or
    `trace-leaf` exits 2 as a usage error.
  - `run-elf --compact` emits `{ ok, outcome, exit, stdout, stderr, stdoutTruncated, stderrTruncated, verified }`
    on pass, and `{ ok, outcome, exit, signal, signalName, faultClass, faultRegion, faultOffset, stdout, stderr, stdoutTruncated, stderrTruncated, source, verified }`
    on failure. Combining `--compact` with `--break-offset` or `--watch-addr` exits 2.
  - `lint --compact` emits `{ ok, code, file[, scope], problems: [], advisories[, advisories_truncated] }` on pass, and
    `{ ok, code, message, file[, scope], problem_count, problems[, advisories_truncated] }` (up to 10 problems) on failure. Full and compact `lint` reports include `advisories_truncated: true` only when the advisory list is truncated at the per-report cap.
  - `fmt` accepts `--no-decode` (mutually exclusive with `--fix-sizes`) to skip instruction decoding on raw/unmodeled hex sources while retaining the mandatory `format-byte-change` and `format-not-idempotent` gates, and preserves per-line scoped `word-order` (`bytes`, `le16`, `le32`, `le64`) and 64-bit address rulers (`0x100004000:`, up to 16 hex digits within `Number.MAX_SAFE_INTEGER`).
  - `lint-offsets --compact` emits `{ ok, code, file[, scope], problems: [] }` on pass, and
    `{ ok, code, message, file[, scope], problem_count, problems }` (up to 10 problems) on failure.
  - `run-leaf` also accepts `--file <leaf.hex>` (parsing `.hex` source including offsets,
    comments, and AArch64 `; word-order: le32`, and defaulting `--source` to `<leaf.hex>`) and
    batch cases via repeatable `--case <stdin_hex>[=<expected_int>]` or `--cases <json-file>`
    (up to 64 cases, with 64-bit signed/unsigned decimal expected values). With `--compact`, batch
    runs emit `{ ok: true, verified, cases, passed }` when all cases have passing expectations
    (or include `results` when expectations are omitted), and `{ ok: false, verified, cases, passed, failed }`
    (up to 10 failures) on failure/mismatch. Combining `--case`/`--cases` with `--stdin`,
    `--stdin-hex`, `--elf`, `--break-offset`, `--watch-addr`, `--predict`, or `trace-leaf` exits 2.
  - `catalog search --compact` emits `{ ok, matched, matches: [{ id, target, profile, bytes, summary }] }`.
    `catalog show --compact` emits `{ ok, id, target, profile, bytes, summary, params, returns, clobbers[, hex][, wrote] }`.
  - `observe --compact` emits `{ ok, revision, range_id, file_offset, capacity, used_length, instructions, bytes_hex }`
    (omitting the decoded instruction table). Combining `observe --compact` with `--flow` exits 2.
  - When `--scope` and `--compact` are combined on `verify-leaf`, `lint`, or `lint-offsets`, the
    full check still runs and the compact summary includes `scope` (the scope spec string).
  - `new --compact` and `create --compact` emit `{ ok, dir, target, abi, revision, ranges, range_id, used_length, cases }` (where `cases` is the count).
  - `write --compact` emits `{ ok, revision, range, used_length, capacity, cases }` (count). `edit --compact` emits `{ ok, revision, range, offset, length }`.
  - `test --compact` emits `{ ok, code, ranges, executed: false, cases: 0 }` on an empty suite,
    `{ ok, code, range, executed: true, cases, passed }` on pass, and `{ ok, code, message, range, executed: true, failed }` (up to 10 failing cases) on failure. Combining `test --compact`
    with `--threads`, `--scripts`, `--coverage`, or `--coverage-dir` exits 2.
  - `receipt --compact` emits `{ ok, code, revision, receipt_digest, ranges, cases }`.
  - `fmt --compact` emits `{ ok, code, file, changed, check }` on pass (`{ ok: false, code, message, file, ... }` on refusal).
    `pack --compact` emits `{ ok, code, file, out, bytes, executable }`.
    `catalog place --compact` emits `{ ok, revision, range, offset, bundle, used_length, capacity, summary, params, returns, clobbers }`.
    `offset propose --compact` (or `--json` under compact mode) emits `{ ok, at, delta, relocated, proposed_hex, suggested_commands }`
    (or `{ ok, delta, shifted, diff }` for WebAssembly).
    `audit --compact` emits `{ ok, code, project, total_exceptions, max_exceptions, unsafe_bytes, total_code_bytes, problems }`
    (up to 10 problems). `revisions`, `rollback`, and `project-abi` emit single-line JSON under `--compact`.
    All of these validate output mode before reading or mutating files.
- Output verbosity defaults and overrides (`ZERO_OUTPUT`, `--compact`, `--no-compact`):
  - Precedence (highest first): (1) explicit `--compact` or `--no-compact` (passing both exits 2).
    (2) `ZERO_OUTPUT=compact` or `ZERO_OUTPUT=full` (ASCII case-insensitive, any other non-empty
    value exits 2). (3) reliable coding-agent environment detection when `ZERO_OUTPUT` is unset or
    empty. (4) full JSON default for people, scripts, and CI.
  - Documented coding-agent environment signals (truthy, i.e. non-empty and not `"0"` or `"false"`):
    `AI_AGENT`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX`, `CODEX_CI`,
    `CODEX_THREAD_ID`, `CURSOR_AGENT`, `OPENCODE`, `AMP_CURRENT_THREAD_ID`, `GOOSE_PROVIDER`,
    `AIDER_MODEL`, `WINDSURF_AGENT`, `GEMINI_CLI`. Generic CI/TTY variables (`CI`, `TERM`) never
    trigger compact output.
  - When compact output is enabled implicitly by `ZERO_OUTPUT=compact` or agent detection (not
    explicit `--compact`), commands whose requested flags require full output (`trace-leaf`,
    `run-leaf` with `--break-offset`/`--watch-addr`/`--predict`, `run-elf` with
    `--break-offset`/`--watch-addr`, `observe` with `--flow`, and `test` with
    `--threads`/`--scripts`/`--coverage`/`--coverage-dir`) automatically fall back to full output
    instead of failing. Explicit `--compact` combined with those flags continues to exit 2.
  - `zero mcp` sets `ZERO_OUTPUT=full` for child CLI calls when `ZERO_OUTPUT` is unset so MCP
    structured-content schemas remain stable inside agent environments.
- `zero coverage --wasm <path> --cases <json> [--target wasm32-core|wasm64-core]` collects
  verified instruction, branch (`if`, `br_if`, `br_table` selector arms, `select`), and true
  call-entry coverage through the built-in `wasm32`/`wasm64` stepping interpreter (`onStep`,
  `onCall`, `onBranch`), and `zero fuzz --project <wasm-proj> --coverage` collects sealed fuzz
  counters on WebAssembly targets.
- `zero coverage merge --counters <file-or-dir>... -o <path> [--project <dir>] [--require-sealed]`
  validates subject compatibility, checks `tests_digest` against the project when `--project`
  is supplied, deduplicates subset lineage cleanly, refuses conflicting or partially
  overlapping merges (`cov-merge-conflict`), preserves separate `test_hits` and `fuzz_hits`
  across nested merges, and seals trusted `direct` merges when the evaluator key is available.
  Failure codes: `cov-empty-target`, `cov-empty-suite`, `cov-overlapping-spans`,
  `cov-source-mismatch`, `cov-source-contradiction`, `cov-decoder-mismatch`,
  `cov-target-unsupported`, `cov-backend-unavailable`, `cov-raw-invalid`,
  `cov-raw-unreadable`, `cov-merge-empty`, `cov-merge-incompatible`, `cov-merge-conflict`,
  `cov-stale-tests`, `cov-untrusted-evidence`, `cov-write-failed`.
- Portable cross-OS CLI (`zero xplat-*`, lazy-loaded in `src/cli.ts` with zero cold-start impact on default Linux commands; skill `skills/zerolang-xplat/SKILL.md` with `skills/zerolang/SKILL.md` unchanged; `host-abi-v1` sealed with `HOST_ABI_SEALED = true` and `HOST_ABI_VERSION = "host-abi-v1"` after the 566-trial live `L1`/`M`/`W` Fresh-Agent Gate and all 5 v1 native CI cells, with the single user-approved `host-abi-v1-win32-astra-ci95` CI95 waiver recorded explicitly in `bench/xplat-fresh-agent/manifest.json` and `scoreFreshAgentGate` receipts under `waivers_applied`):
  - `xplat-abi`, `xplat-verify`, `xplat-pack`, `xplat-verify-image`, `xplat-run`, `xplat-test`,
    and `xplat-qualify` share one uniform command, exit-code (`0` pass, `1` refusal, `2` usage),
    and JSON/`--compact` surface across Linux, macOS, and Windows (promoted out of `--experimental=xplat`).
  - `xplat-pack` enforces `verifyCore` + `verifyWriteSafety` (`proved-in-bounds`), writes packed
    containers atomically (temp file + rename), and binds receipts to `verified_subject_digest`.
    `xplat-verify`, `xplat-pack`, and `xplat-verify-image` accept optional `--layout xplat-112k-v1|xplat-large-v1`
    (default `xplat-112k-v1` with 80 KiB code / 16 KiB rodata at `+0x14000`; opt-in `xplat-large-v1`
    with 256 KiB code / 1 MiB rodata at `+0x40000`, keeping the sealed `host-abi-v1` summary digest
    bit-identical and adding `layout_large_v1` to `xplat-abi`), `--cpu-level` (`x86-64-v1..v4` on
    `x86_64`, `armv8.0-a|armv8.2-a` on `aarch64`, stamping pinned verbatim startup CPUID/XGETBV,
    Linux `AT_HWCAP`, or Win32 `IsProcessorFeaturePresent` gates that exit `126` on missing hardware
    features; Apple Silicon `darwin-aarch64` relies on the `minos 14.0` hardware floor),
    `--max-stack-bytes` (default `196608` B = 192 KiB; opt-in up to `2097152` B = 2 MiB requiring OS
    stack reservation via `PT_GNU_STACK.p_memsz` / `LC_MAIN.stacksize` / PE32+ `SizeOfStackReserve ==
    SizeOfStackCommit` and statically proved 4 KiB page-touching stack-probe prologues, failing closed
    with `core-stack-probe-missing`), and `--codesig-id` (1..255 UTF-8 byte Mach-O CodeDirectory
    identifier on `darwin-*` with dynamically derived `codeSigBytes`). Win32 ARM64 `.xdata` emission
    supports `alloc_l` (`0xE0`), `save_fregp`/`save_fregp_x`/`save_freg`/`save_freg_x` (`d8..d15`),
    and `save_reg`/`save_reg_x`/`save_regp_x`, and Win32 x86-64 `.xdata` supports `UWOP_ALLOC_LARGE`
    `info=1`. Unknown layouts fail closed with `xplat-unknown-layout`.
  - `xplat-run --unverified` refuses native execution (`unverified-native-forbidden`) on macOS
    and Windows targets and directs callers to `--mode emu` (virtual host emulator).
  - `xplat-qualify` (`schema: "zerolang-xplat-catalog-qualification-v1"`) qualifies existing
    native `self_verified` catalog bundles in-place under `verifyCore({ entryMode: "leaf" })`
    and binds each qualified bundle to its `verified_subject_digest` with zero `@0.0.1`
    duplication; `contract.code_sha256` mismatches (`catalog-code-digest-mismatch`) and
    `verify-core` failures fail closed.
- Verified catalog bundle dependency manifests (`deps.json`, schema `zerolang-deps-v1`) and
  atomic transitive placement (`zero catalog place --with-deps`):
  - A catalog bundle may seal an optional `deps.json` in `manifest.json` (`files["deps.json"]`)
    declaring `{ schema: "zerolang-deps-v1", deps: [{ id, version, bundle_digest[, slot_index] }] }`
    (at most 64 entries, `slot_index` in `0..63`, no duplicates, no self-dependency). Bundles
    stay immutable and are copied verbatim; no instruction bytes are rewritten or relocated.
  - `zero catalog place --with-deps [--dep-range <domain/name>=<range_id>...]` resolves the
    transitive dependency graph in deterministic topological order (leaves first, root last),
    fails closed on cycles (`catalog-dep-cycle`), depth `> 16` or count `> 64` (`catalog-dep-limit`),
    missing bundles (`bundle-unknown`), pinned digest mismatches (`catalog-digest-mismatch`),
    target mismatches (`catalog-dep-target-mismatch`), digest conflicts (`catalog-dep-conflict`),
    or insufficient empty code ranges (`capacity-overflow`), reuses already-placed matching
    dependencies, verifies all ranges, and publishes one atomic revision with additive
    `placed_deps`.
  - Without `--with-deps`, `zero catalog place` fails closed with `catalog-dep-missing` when
    any declared dependency is not already placed in the project. `placementTargets` checks
    every placed bundle's declared `deps.json` on every verification pass and populates
    `CallTarget.callees` so inter-range DAG acyclicity enforces bundle dependencies too.
- Streaming ISA profiles and `zerolang-contract-v2` status/step ABI extensions:
  - `zerolang-stream-v1` (`linux-x86_64`) branches above `zerolang-func-v3` and
    `zerolang-stream-arm64-v1` (`linux-aarch64`) branches above `zerolang-func-arm64-v2`,
    expanding verified input spans to `maxInputBytes = 65536` (`64 KiB`), local stack frames to
    `maxStackBytes = 1024`, and induction widening to `widenCap = 131072` while keeping all
    frozen v1/v2/v3 profiles unchanged and admitting no vector opcodes.
  - `zerolang-contract-v2` accepts optional top-level `status_abi` (`"raw" | "errno" |
    "library_status_v1"`) and `step_contract` (`{ api_shape, state_reg, state_bytes,
    state_align, state_version }`). Both fields are refused on `zerolang-contract-v1`.
  - Under `status_abi: "library_status_v1"`, `abi.returns[0]` must be a signed 64-bit integer
    whose `min` lies in `-0x100FF..-0x10000` (`-65791..-65536`) and whose `max >= 0`, strictly
    disjoint from Linux `-errno` (`-4095..-1`). Frozen codes: `STATUS_OK = 0`,
    `ERR_OVERFLOW = -0x10001`, `ERR_SYNTAX = -0x10002`, `ERR_TRUNCATED = -0x10003`,
    `ERR_INVALID_ARG = -0x10004`, `ERR_NOT_FOUND = -0x10005`, `ERR_WOULD_BLOCK = -0x10006`,
    `ERR_AUTH_FAILED = -0x10007`, `ERR_IO = -0x10008`, `STATUS_NEED_INPUT = -0x10009`,
    `STATUS_HAVE_OUTPUT = -0x1000A`, `STATUS_EOF = -0x1000B`, `STATUS_CANCELLED = -0x1000C`.
    Full-width 64-bit parsed values travel in a secondary register or caller-owned output pointer.
  - Under `step_contract`, `api_shape` must be `"sans_io_step"`, `"stateful_init"`, or
    `"stateful_finish"`, `state_reg` must reference a declared non-nullable `"readwrite"` pointer
    parameter with alignment `>= state_align` (`8 | 16`) and constant `span_bytes` `>= state_bytes`
    (`16..65536`, multiple of `state_align`), `state_version` must lie in `1..65535`,
    `memory.side_effect_class` cannot be `"pure"`, and `termination.kind` cannot be `"os_blocking"`.
- Audited OS host runtime templates for opt-in `host-abi-app-v1` (slots `33..46` and `51`) and opt-in
  `host-abi-gpu-v1` (slots `47..50`):
  - Native templates live in `native/app-template-linux.c` (`linux-x86_64`, ELF64),
    `native/app-template-win32.c` (`win32-x86_64`, PE32+), and `native/app-template-macos.m`
    (`darwin-aarch64`, Mach-O 64-bit), sharing the atomic `ZLGPU1` and additive `ZLGPU2`
    validator and deterministic built-in renderer in `native/zl-gpu-v1.h`.
  - Per-call I/O cap: all three native app templates (`ZL_IO_MAX_BYTES`) and Headless Replay v2
    (`XPLAT_GUI_V1_LAYOUT.maxIoBytes`, `src/xplat/headless-app.ts`) enforce the same `16 MiB`
    (`16,777,216` bytes) per-call cap on `host_read` (slot `1`), `host_write` (slot `2`), and
    `host_audio_write` (slot `41`). Lengths `<= 16 MiB` are accepted without clamping; any length
    `> 16 MiB` fails closed with `-EINVAL` (`-22`) before guest-buffer validation (`-EFAULT`) after
    handle validation (`-EBADF`) on `host_read`/`host_write`.
  - Read-only app-bundle asset file access (`host_open` slot `12`, `host_seek` slot `25`,
    `host_read` slot `1`, `host_close` slot `3`, `host_mmap_ro` slot `51` at `-0x340`, and
    `host_mem_free` slot `5`) is implemented identically across all three native templates and
    Headless Replay v2 (`src/xplat/headless-app.ts` via `assetFiles`):
    - **Bundle root:** Linux pins `/proc/self/exe`'s parent directory (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`);
      macOS pins `<App>.app/Contents/Resources` when running from `.../Contents/MacOS/<exe>` and
      falls back to the executable's directory for standalone images; Windows canonicalizes the
      executable's directory via `GetFinalPathNameByHandleW`; Headless Replay v2 serves keys from
      `HeadlessAppRunOptions.assetFiles`.
    - **Path confinement & read-only flags:** `host_open(path, plen, flags, mode)` accepts only
      strictly read-only flags (`RDONLY` or `RDONLY | NOFOLLOW`, returning `-EACCES` on write/create
      flags and `-EINVAL` on unknown bits) and strictly canonical relative UTF-8 POSIX paths
      (`1..240` bytes, no leading/trailing `/`, no `//`, no `.` or `..` segments, no `\`, no `:`,
      no NUL/control bytes, and no Windows reserved device names). Native templates refuse symlinks
      and junctions at every component (step-by-step `openat(..., O_NOFOLLOW)` on Linux/macOS;
      reparse-point checks + `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `GetFinalPathNameByHandleW`
      prefix verification on Windows) and admit regular files only (`-EISDIR` for directories,
      `-EACCES` for symlinks/escapes/special files, `-ENOENT` when absent).
    - **Bounded handles & read-only mmap (`slot 51`):** Concurrent open file handles are capped at
      `64` (`-EMFILE`), with non-wrapping handle generation retirement and strict handle-kind
      separation (`host_write` refuses read-only asset handles with `-EBADF`; `host_seek` refuses
      stdio/window/audio/gpu handles with `-EBADF`). `host_mmap_ro(h, off, len, flags)` (`flags`
      must be `0`, `len > 0`, `off + len <= file_size` checked against `fstat`/`GetFileSizeEx` to
      prevent `SIGBUS`, shared `64 MiB` / `128`-entry ceiling with `host_mem_alloc`) maps
      `file[off .. off + len)` strictly read-only (`PROT_READ` / `PAGE_READONLY` / `PERM_R`),
      remains valid after `host_close(h)`, and is released via `host_mem_free(ptr, len)` with exact
      `len`.
    - **Verifier-visible buffer bounds:** `verifyWriteSafety` models `host_mmap_ro` with
      `allocEffect: "alloc_ro"` using the `len` argument (`arg[2]`), refining non-negative returns
      to a distinct read-only region `alloc_ro(id)` with proved readable span `[0, minLen)` and
      forbidding stores, `ptr_w` host output buffers, reads past `minLen`, unchecked-errno
      dereferences, and post-`host_mem_free` use-after-unmap. Without `GPU_V1`, `ZLAPPV1`
      `slot_mask_hi` admits slots `32..46` and `51` (`0x00087fff`); with `GPU_V1`, it admits
      `32..51` (`0x000fffff`), keeping `52..63` permanently forbidden.
  - Opt-in additive `ZLGPU2` command streams (`"ZLGPU2\0\0"` header, `src/xplat/gpu-v1.ts` and
    `native/zl-gpu-v1.h`) keep `ZLGPU1` (`"ZLGPU1\0\0"`, opcodes `1..11`, fixed `16,777,216`
    pixel-work budget, and `computeGpuV1ExtensionDigest()`) unchanged while adding opcodes
    `12=BIND_INDEX_BUFFER` (`U16`/`U32`, aligned byte offset, `INDEX` usage),
    `13=DRAW_INDEXED` (bounds-checked against both the index buffer and every bound vertex
    buffer, `<= 1,000,000` indices per draw, `<= 4,000,000` indices per submit),
    `14=BIND_UNIFORM_BUFFER` (`slot` in `0..7`, `16 B`-aligned offset, `1..65536 B`, `UNIFORM`
    usage), `15=UPLOAD_TEXTURE_2D` (outside render pass, sub-rect bounds-checked), and
    `16=BIND_TEXTURE_2D` (`slot` in `0..7`, sampler flags mask `0x3`, refusing active render
    target feedback hazards with `gpu-texture-target-hazard`), plus a backend-scaled per-submit
    pixel-work budget (`"null"` backend scales `8×` target pixels up to `128 Mi` pixels,
    supporting multi-pass 4K framebuffers; `"hardware"` backend scales `64×` target pixels from
    `256 Mi` up to `512 Mi` pixels; `ZLGPU1` remains capped at `16 Mi` pixels). All validation
    remains atomic before any state mutation.
  - Guest program bytes (`core_code` up to `16 MiB`, `core_rodata` at `core + 0x1000000` up to
    `64 MiB`, and placed catalog routines) remain 100% zero generated code, verified by SHA-256
    inside the 72-byte-header `ZLAPPV1` payload (`src/xplat/app-payload.ts`) before the host
    template maps code pages `PROT_READ|PROT_EXEC`.
  - Compiled host templates are runtime lab equipment (never guest code), built from audited
    source with zero third-party dependencies and zero binaries committed to git via
    `scripts/build-app-templates.ts` (`pnpm run build:app-templates`, supporting `--verify-repro`
    byte-for-byte rebuild-and-compare and emitting `app-templates.manifest.json`, schema
    `zerolang-app-templates-v1`), pinned by SHA-256, and verified byte-for-byte via
    `verifyPinnedTemplateImage` and `zero xplat-app-verify-image` (`app-template-digest-mismatch`,
    `app-template-manifest-mismatch`, and `app-image-rederive-mismatch` fail closed on any
    1-byte mutation). For `darwin-aarch64`, the builder keeps the `LC_UUID` load command required
    by macOS dyld, zeroes its 16 UUID bytes for byte-identical builds, ad-hoc signs the binary with
    `codesign --force --sign -`, and records the final signed digest in the manifest.
  - `patchPinnedAppImage` and `verifyPinnedAppImage` accept only `"elf64"`, `"pe32plus"`, and
    `"macho64"` (`app-image-bad-format` otherwise), refuse templates above `128 MiB`
    (`app-image-template-too-large`), and refuse a pinned section that overlaps the ELF/Mach-O/PE
    header structures, the ELF program header table or section header table, or `.shstrtab`. For
    `"macho64"`, `patchPinnedMachOAppImage` emits a fresh deterministic `CS_ADHOC`
    `LC_CODE_SIGNATURE` SuperBlob after patching `__ZEROLANG,__pin` and `__ZEROLANG,__payload`,
    self-verifies every SHA-256 page hash, and fails closed with
    `app-image-macho-resign-unsupported` when no safe signing layout exists.
  - `zero xplat-app-pack` emits optional `zerolang-app-receipt-v1` JSON receipts (`--receipt`)
    with 4-class byte accounting (`authored_core_bytes`, `catalog_bytes`, `host_template_bytes`,
    `shader_bytes`, `total_image_bytes`), and `--bundled-template` resolves a non-symlink
    `app-template-<target>` strictly beside the installed `zero` executable (or an explicit
    `--template-dir`), never from `process.cwd()`, requiring an independently trusted SHA-256
    pin compiled into `zero` or passed via `--expected-template-sha256` (`app-template-pin-required`
    otherwise).
- Multi-arch pinned `rodata` (`256 KiB` tier), sealed external read-only data packs
  (`zerolang-data-pack-v1`), and WebAssembly multi-memory `#1` store-free proofs:
  - `zerolang-manifest-v2` bundles with `kind: "data"` may seal `data-pack.json`
    (`schema: "zerolang-data-pack-v1"`) declaring `id`, `version`, `format` (`"raw-table" |
    "tzif-pack" | "ucd-pack" | "cldr-pack" | "lookup-trie"`), `license`, `upstream_source`,
    and up to `64` binary tables under `data/` (total `<= 16 MiB`, power-of-two `align` in
    `1..64` or `4096`, optional `record_bytes` dividing `bytes` evenly). `validateBundleDir` enforces
    that every declared table is sealed in `manifest.json` with matching byte length and
    SHA-256 digest and refuses unsealed `data-pack.json` files on disk.
  - `verifyWasmReadOnlyMemory1` and `verifyDecodedWasmReadOnlyMemory1` (`src/wasm/rodata-memory.ts`)
    statically prove over the decoded `WasmDecodedModule` AST that a WebAssembly module's second
    linear memory (`memIdx === 1`) is non-shared, bounded (`<= 4` pages = `256 KiB` by default),
    module-owned (not imported, since any imported memory `#1` coexists with imported memory `#0`
    and could alias the same host memory), unexported (or explicitly attested read-only via
    `attestedReadOnlyExportMem1`), and free of all local, intra-module callee, SIMD, atomic, bulk
    (`memory.grow`, `memory.fill`, `memory.init`, `memory.copy` with destination `memIdx === 1`),
    and host writes (`wasm-rodata-mem1-host-write`) while permitting loads, non-memory Core/SIMD
    ops, and `memory.copy` with source `memIdx === 1`.
- Catalog revocation registry (`catalog/yanked.json`, schema `zerolang-yanked-v1`) and
  dependent-closure inspection (`zero catalog dependents`):
  - `<catalog-root>/yanked.json` declares `{ schema: "zerolang-yanked-v1", entries: [{ bundle_digest, id, version, advisory_id, reason[, replaced_by] }] }`
    (at most 4096 entries, unique `bundle_digest`s). A symlinked, group/world-writable, or
    malformed `yanked.json` always fails closed with `catalog-yanked-invalid`.
  - Both `zero catalog place` (via `--id` or `--bundle`) and whole-project verification
    (`resolveBundle` / `placementTargets`) refuse any yanked `bundle_digest` by default with
    `catalog-bundle-yanked`, reporting `advisory_id`, `reason`, and optional `replaced_by`.
  - `zero catalog dependents (--digest <sha256:...> | --id <domain/name[@ver]>) [--catalog-dir <dir>] [--compact | --no-compact]`
    scans sealed `deps.json` manifests across the catalog and reports `matched_bundles`,
    `yanked` status, `direct_dependents`, and `transitive_dependents` (deterministic BFS order).
- Fixed-slot callee closures (`closure.json`, schema `zerolang-closure-v1`):
  - `zerolang-manifest-v2` bundles with `kind: "set"` may seal `closure.json`
    (`schema: "zerolang-closure-v1"`) declaring `id`, `version`, `target` (`"linux-x86_64"` or
    `"linux-aarch64"`), page-aligned `base_va`, `total_bytes` (`<= 262144`, multiple of `16`),
    up to `64` disjoint 16-byte-aligned fixed-capacity `slots`, and a strictly acyclic `edges`
    call graph (`closure-cycle` fails closed).
  - Bytes are authored directly and verified verbatim with zero relocation or rewriting:
    `verifyClosureBundle` validates all manifest seals, decodes every slot's final bytes,
    proves every direct `call`/`bl` targets an allowed `entry_offset` of a declared `edges`
    destination (`closure-undeclared-edge` and `entry-into-interior` fail closed), and
    discharges full compositional contracts via `verifyLeaf` with `CallContext` across all slots.
- Orthogonal opt-in system-capability and atomic profile features (`+io`, `+mmap`, `+threads`,
  `+atomic`, x86-64 `+cx16`, and AArch64 `+lse`):
  - Non-leaf native profiles (`zerolang-func-v2` and above on `linux-x86_64`;
    `zerolang-func-arm64-v2` and above on `linux-aarch64`) accept orthogonal least-privilege
    capability features `+io` (`syscall:read`, `syscall:write`, `syscall:exit`), `+mmap`
    (`syscall:mmap_rw`, `syscall:mprotect`, `syscall:seccomp`), and `+threads`
    (`syscall:futex`, `syscall:clone`) to call digest-pinned audited `catalog/sys/*` and
    `catalog/sys-arm64/*` primitives with full call-site contract checking (including signed
    `SIntVal` bounds such as `openat(AT_FDCWD = -100)` and `mmap(fd = -1)`). Pure v1 leaves
    (`zerolang-leaf-v1`, `zerolang-catalog-v1`, `zerolang-leaf-arm64-v1`) reject `+io`, `+mmap`,
    and `+threads` fail-closed, and raw `syscall`/`svc` instructions remain permanently refused.
  - Opt-in `+atomic` admits bounded, naturally aligned atomic memory operations, barriers, and spin
    hints (`lock add/sub/and/or/xor/inc/dec/not/neg/xadd/cmpxchg` + `pause`, `sfence`, `mfence` on
    x86-64 from `zerolang-func-v2+atomic`, plus 16-byte aligned `lock cmpxchg16b` under
    `+atomic+cx16` gated on the `cx16` CPUID feature bit; `lfence` is admitted generally from
    `zerolang-leaf-v1`; `ldar*`/`stlr*`/`ldxr*`/`ldaxr*`/`stxr*`/`stlxr*`, 64-bit/128-bit pair
    exclusives `ldxp`/`ldaxp`/`stxp`/`stlxp`, `clrex`, `dmb`/`dsb`/`isb`/`ssbb`/`pssbb`, and
    `yield` on AArch64 from `zerolang-func-arm64-v2+atomic` and `zerolang-neon-arm64-v1+atomic`,
    plus ARMv8.1 LSE single-word atomics `ldadd*`/`ldclr*`/`ldeor*`/`ldset*`/`ldsmax*`/`ldsmin*`/
    `ldumax*`/`ldumin*`/`stadd*`/`stclr*`/`steor*`/`stset*`/`stsmax*`/`stsmin*`/`stumax*`/`stumin*`/
    `swp*`/`cas*` and pair `casp*` under `+atomic+lse` gated on `hwcap_atomics`). Every atomic
    memory access requires static proof of natural alignment — including 16-byte alignment for
    `lock cmpxchg16b` and full pair alignment (8 B for 32-bit pairs and 16 B for 64-bit pairs on
    `casp*`/`ldxp`/`ldaxp`/`stxp`/`stlxp`;
    `unaligned-memory-access` otherwise) — writable-region span bounds, stack-spill invalidation on
    `write`/`readwrite` in both main and IR verifiers, and concurrent-havoc register widening
    (`proveExact: false`, `ctEligible: false`). Non-temporal pair loads/stores (`ldnp`/`stnp`) and
    no-fault cache prefetches (`prfm`/`prfum`) are admitted on non-leaf AArch64 profiles
    (`zerolang-func-arm64-v2`, `zerolang-neon-arm64-v1`, and dominating profiles, with `ldnp`/`stnp`
    excluded from `+atomic` ordering claims and all four excluded from constant-time). Unlocked
    `cmpxchg16b`, `lock adc/sbb/bts/btr/btc`, segment-prefixed TLS accesses (`fs:`/`gs:` / `+tls`),
    and AArch64 `dfb` stay fail-closed (`core-atomic-forbidden` in `xplat`); portable `xplat` cores
    admit baseline sequential atomics subject to proved spatial bounds and natural alignment
    (`core-unaligned-atomic`).
  - Opt-in `+adx` admits x86-64 ADX dual-carry-chain arithmetic (`adcx`, `adox` on 32/64-bit
    register or memory sources) from `zerolang-func-v2+adx`, gated on the hardware CPUID `adx`
    feature bit (`requiredCpuFeatures: ["adx"]`, `X64_FEAT_ADX` in ELF startup gates). On x86-64,
    `push imm` (`0x6a`/`0x68`, 64-bit sign-extended) is admitted from `zerolang-func-v2` (while
    16-bit `push`, `push rsp`, and memory-source `push`/`pop` remain refused), `rcl`/`rcr` are
    admitted from `zerolang-func-v3`, and BMI2 `pdep`/`pext` are admitted from `zerolang-avx2-v1`
    (`x86-64-v3`).
  - Opt-in x86-64 hardware crypto features (`+aes`, `+pclmul`, `+sha`):
    - Legacy SSE AES-NI (`aesenc`, `aesenclast`, `aesdec`, `aesdeclast`, `aesimc`,
      `aeskeygenassist`), PCLMULQDQ (`pclmulqdq`), and SHA-NI (`sha1rnds4`, `sha1nexte`,
      `sha1msg1`, `sha1msg2`, `sha256rnds2` with implicit `xmm0` read, `sha256msg1`,
      `sha256msg2`) are admitted from `zerolang-simd-v1` with the matching orthogonal feature
      (`+aes`, `+pclmul`, or `+sha`), enforce 16-byte alignment on memory operands, and require
      their respective CPUID bits (`aes`, `pclmulqdq`, `sha`).
    - VEX-128 hardware crypto (`vaesenc`, `vaesenclast`, `vaesdec`, `vaesdeclast`, `vaesimc`,
      `vaeskeygenassist` under `+aes`; `vpclmulqdq` under `+pclmul`) is admitted from
      `zerolang-avx2-v1` (`requiredCpuLevel: "x86-64-v3"`, gated on `aes`/`pclmulqdq`; 256-bit
      VEX forms remain refused so CPUs without `VAES`/`VPCLMULQDQ` stay fail-closed).
    - All 21 forms lift in the `havoc` tier (`proveExact: false`), are DOITM v2 constant-time
      eligible (`ctEligible: true`), and remain disallowed in portable `xplat` cores
      (`core-cpu-feature-disallowed`).
  - Opt-in AArch64 hardware CRC32 and Cryptographic profile features (`+crc32`, `+aes`, `+pmull`,
    `+sha1`, `+sha256`):
    - `+crc32` admits pure scalar GPR `crc32{b,h,w,x}` and `crc32c{b,h,w,x}` (`opClass: "crc32"`,
      form keys `base:crc32*:reg`) from `zerolang-leaf-arm64-v1+crc32` upward, gated on
      `hwcap_crc32`.
    - `+aes` (`aese`/`aesd`/`aesmc`/`aesimc`, gated on `hwcap_aes`), `+pmull` (64x64->128
      `pmull`/`pmull2`, gated on `hwcap_pmull`), `+sha1` (`sha1c`/`sha1p`/`sha1m`/`sha1h`/
      `sha1su0`/`sha1su1`, gated on `hwcap_sha1`), and `+sha256` (`sha256h`/`sha256h2`/
      `sha256su0`/`sha256su1`, gated on `hwcap_sha2`) use `opClass: "neon_crypto"` (`neon:*:reg`)
      and require a NEON-capable base profile (`zerolang-neon-arm64-v1` upward), enforcing
      callee-saved SIMD (`v8`..`v15`) preservation and keeping frozen base profiles unchanged.
    - All five extensions are dual-decoded across `decode-arm64.ts`, `oracle-arm64.ts`, and
      `llvm-mc`, backed by specification-grade Arm ASL (`arm-asl-a64-2025-12`) provenance rows in
      `src/verify/isa-reference.ts`, and verified in lockstep across both the main verifier and
      the IR verifier (`proveExact: false`, `ctEligible: true`).
- Tiered foreign ELF64 inspection (`zero inspect-elf`, schema `zerolang-inspect-elf-v1`):
  - `zero inspect-elf --elf <path> [--target <id>] [--match <substring>] [--symbol <name> [--symbol-va <va>]] [--abi <id>] [--profile <id>] [--caller-stack-bytes <n>] [--max-leaf-bytes <n>] [--max-symbols <n>] [--no-leaf-audit] [--require-hardening] [--compact | --no-compact]`
    produces a bounded, read-only, four-tier inspection report for static or dynamically linked
    `linux-x86_64` and `linux-aarch64` ELF64 images up to 64 MiB.
  - Every report sets `whole_image_verified: false` and reports each tier independently:
    1. `container` (`verifyElfHardening`: `hardening_ok`, `hardening_failed_checks`, W^X, NX stack,
       guard gaps, PIE, RELRO, `PT_INTERP`, `PT_DYNAMIC`, `PT_TLS`, CET / BTI+PAC, `binary_class`,
       `recommended_elf_mode`, and `recommended_allow_syscalls`).
    2. `symbols` (`parseForeignElf`: `.symtab` / `.dynsym` / `.gopclntab`, executable interval-union
       coverage in basis points, `PT_DYNAMIC` relocation count and audit digest).
    3. `syscalls` (`buildForeignSyscallInventory`: conditional raw syscall sites and PLT/GOT imports).
    4. `leaf_audit` (bounded per-symbol classification into `verified-leaf` with
       `verification_subject_digest`, `decoded-only` with verifier refusal code, `undecodable`
       with decoder offset/bytes, or `skipped`).
  - By default, a hardening failure sets `tiers.container: "hardening-failed"` and lists each
    failing check in `container.hardening_failed_checks` while still returning `ok: true`,
    `code: "inspected"`, and exit code `0`. Passing `--require-hardening` fails closed on a
    hardening failure with exit code `1`, `ok: false`, `code: "hardening-failed"`, a readable
    `message` naming each failing check, and top-level `failed_checks` alongside the full four-tier
    report.
  - Malformed, non-ELF64, unsupported-machine, oversized (> 64 MiB), `--target`-mismatched, or
    missing/ambiguous `--symbol` inputs fail closed with exit code `1`. Invalid flags or unreadable
    paths exit `2`.
- Conditional foreign syscall inventories (`zero syscalls-inventory --elf <path>` and `--wasm <path>`):
  - Every report is read-only and never claims whole-image verification (`verified: false`,
    `whole_image_status: "unknown"`, `inventory_status: "conditional"`).
  - ELF64 (`zerolang-foreign-syscall-inventory-v1`): scans deduplicated executable `PT_LOAD`
    segments for raw syscall encodings (`syscall`/`sysenter`/`int 0x80` on x86-64; `svc`/`hvc`/`smc`
    on AArch64), decodes enclosing symbols under bounded budgets (256 KiB per symbol, 16 MiB and 2M
    instructions total), recovers straight-line intra-block constant syscall numbers across full-width
    GPRs (failing closed to `"unknown"` on branches, memory loads, or partial-register mutations),
    and resolves PLT/GOT calls through the audited `LIBC_WRAPPER_SYSCALLS` mapping.
  - WebAssembly (`zerolang-foreign-wasm-syscall-inventory-v1`): auto-detects `memory64` linear
    memories (`memory64: true`, `target: "wasm64-wasi"`; otherwise `memory64: false`,
    `target: "wasm32-wasi"`), classifies WASI Preview 1 imports against canonical capability tiers,
    and separates explicitly forbidden host-escape imports (`tier: "forbidden"`,
    `permanently_forbidden: true`, listed in `forbidden_imports` / `forbidden_import_count`) from
    unmodeled non-WASI-Preview-1 imports such as WASI Preview 2 (`wasi:*`) and custom `env.*`
    imports (`tier: "non-wasi-unmodeled"`, `permanently_forbidden: false`) and unknown WASI Preview 1
    names (`tier: "unknown"`, `permanently_forbidden: false`), both surfaced in `unmodeled_imports`
    and `unmodeled_import_count` with `non_wasi_import_count == forbidden_import_count + unmodeled_import_count`.
  - WebAssembly Component Model (`zero syscalls-inventory --wasm <path> --component`, schema
    `zerolang-foreign-wasm-component-inventory-v1`, and `zero validate-wasm --component`, schema
    `zerolang-wasm-component-validate-v1`): decodes the Component binary preamble
    (`00 61 73 6d 0d 00 01 00`) and sections `0..11` fail-closed under bounded safety limits
    (16 MiB input, max nesting depth 32, max 4096 sections, max 256 core modules, max 65536 items),
    validates nested components, core/component types, export/core-export/outer aliases,
    instantiation graphs, canonical lift/lower/resource definitions, imports, and exports, extracts
    each embedded Core WebAssembly module verbatim, and validates or inventories each core module.
    Without `--component`, `validate-wasm` and `syscalls-inventory --wasm` remain core-module-only
    and refuse component binaries with `wasm-bad-version`. WASI Preview 2 Canonical ABI capability
    grant verification is not claimed by binary-layer validation or inventory.
- Opt-in unverified foreign ELF64 coverage collection (`zero coverage --elf <path> --unverified`):
  - Without `--unverified`, `zero coverage --elf` keeps its strict verified-symbol contract
    (requiring `--symbol <name>`, passing `verifyLeaf`, sealing `verification_subject_digest`,
    and refusing `--elf-mode dynamic-pie` and memory-remapping syscall profiles).
  - With explicit `--unverified`, `zero coverage --elf` builds a decoded static `CoverageMap`
    (`buildForeignDecodedCoverageMap`) for one `--symbol` or up to `--max-symbols` (default 64,
    max 512) executable symbols filtered by `--match`, without requiring `verifyLeaf`.
  - Whole-ELF runs (`--run-elf`, default when `--symbol` is omitted) execute under `guest-debug`
    (supporting `dynamic-pie`, `static-pie`, and `strict` ELF modes via hardware-breakpoint
    `--step-from` + `--max-steps`, zero `PTRACE_POKETEXT`, with `arm64-emu` parity for static
    AArch64 ELFs). Isolated unverified leaf runs (`--symbol` without `--run-elf`) execute via
    `runGuest(..., unverified: true)`.
  - Every unverified report sets `whole_image_verified: false`, `whole_run_complete: false`,
    `unverified: true`, and `verification_subject_digest: null`, never seals with an evaluator
    key, and refuses `--require-sealed` fail-closed (`cov-unverified-cannot-seal`).
- Same-slot in-place and new-segment ELF64 leaf patching (`zero native-patch-check`, `zero native-patch-apply`,
  `zero native-patch-revert`; schemas `zerolang-native-patch-check-v1`,
  `zerolang-native-patch-manifest-v1`, `zerolang-native-patch-receipt-v1`):
  - Strictly zero code generation: `native-patch-check` is read-only lab equipment that validates
    an `ET_DYN` PIE or hardened fixed-base `ET_EXEC` `linux-x86_64` / `linux-aarch64` ELF64 target
    and author-supplied replacement bytes, runs `inspectForeignElf(..., { requireHardening: true })`
    as a pre-check (never a whole-image verification certificate; `whole_image_verified: false`),
    enforces single-entry isolation (`target-icf-aliased`, `splice-file-mapping-aliased`,
    `target-tail-shared` across both symbolized siblings and full executable `PT_LOAD` segments
    including unsymbolized callers in partially stripped binaries, `exec-segment-unaligned`,
    `target-eh-landing-pad`, `reloc-overlap`, `ifunc-refused`, `elf-type`), entry landing-pad
    preservation (`missing-entry-landing-pad` whenever the original function starts with `endbr64`
    on x86-64 or `bti*`/`paciasp`/`pacibsp` on AArch64), leaf invariants
    (`patch-not-frameless-leaf`, `patch-non-fixed-frame`, `patch-cfa-path-mismatch`,
    `patch-callee-saved-unwound-clobber`, `patch-saved-slot-clobbered`, `patch-stack-imbalance`,
    `patch-call-forbidden`, `patch-syscall-forbidden`, `patch-cpuid-forbidden`,
    `patch-indirect-jump-forbidden`, `capacity-overflow`, `arm64-alignment-invalid`), admitting
    fixed-frame leaves (`stack_bytes > 0`, `calls === 0`) strictly on ELF64 Linux in-place patches
    when `MaxStack(new) <= MaxStack(orig)` AND a matching `.eh_frame` FDE carries emitted and
    independently verified per-PC DWARF CFA + callee-saved restore bytecode
    (`eh-frame-fde-required`, `eh-frame-cfa-capacity-overflow`, `eh-frame-cfa-mismatch`,
    `eh-frame-cfa-invalid`, `eh-frame-cie-incompatible`; PE32+ `pe-patch-check` and Mach-O
    `macho-patch-check` keep non-zero stack frames refused fail-closed as `patch-not-frameless-leaf`),
    empirical non-platform-ABI contract compatibility against the target's original bytes
    (`patch-orig-too-large` when original exceeds the 128 KiB / 32,768-instruction empirical decode
    budget, `patch-extra-clobber`, `patch-extra-flag-clobber`, `patch-missing-vzeroupper`,
    `patch-return-abi-mismatch`, `patch-stack-exceeds-orig`, `patch-extra-memory-write` — never
    assuming platform ABI caller-saved clobbers on local/LTO/`-fipa-ra` targets; extra caller-saved
    clobbers require an explicit justified `clobber_assumption` via `--clobber-basis`,
    `--extra-clobbers`, and `--clobber-justification`, refusing callee-saved registers
    `clobber-assumption-callee-saved` and refusing C-ABI claims on non-`STB_GLOBAL` symbols
    `clobber-assumption-not-global`), fixed-size parameter struct pointer spans up to 16 MiB and
    1/2/4/8/16/32/64-byte alignment via `--struct-bounds <file.json>` (`struct-bounds-invalid`,
    `struct-bounds-justification-required`, `struct-bounds-arg-conflict`), and defaults
    `arg_contract` to `{ "kind": "opaque-ints" }` (zero pointer facts; any argument dereference is
    rejected fail-closed unless an explicit buffer contract `"buf-len-to-u64" | "bytes-slice-to-u64"
    | "string-to-u64" | "mut-buf-len-to-u64" | "two-buf-len-to-u64" | "copy-buf-len-to-u64" |
    "three-buf-len-to-u64"` with a non-empty `justification` of 8..512 characters is declared via
    `--signature` + `--contract-justification`, else `arg-contract-justification-required`), and
    prints a ready-to-commit `proposed_manifest` (including optional `clobber_assumption` and
    `struct_bounds`), `empirical_contract` summary, and explicit `assumptions` ledger containing
    exact `code` (plus trap padding `0xCC` / `brk #0`) and optional in-place `.eh_frame` CFA splices
    pinned to `input_binary_sha256` and `expected_output_sha256`. It writes zero files.
  - `native-patch-apply --elf <path> --manifest <path> --out <path> [--receipt <path>]` synthesizes
    zero instructions: it verifies `input_binary_sha256` and `input_binary_bytes`, runs pre-splice
    hardening, re-runs target isolation (`target-icf-aliased`, `target-tail-shared`), entry
    landing-pad preservation (`missing-entry-landing-pad`), empirical contract verification
    (`patch-extra-clobber`, `patch-extra-flag-clobber`, `patch-missing-vzeroupper`,
    `patch-return-abi-mismatch`, `patch-stack-exceeds-orig`, `patch-extra-memory-write`),
    `clobber_assumption`/`struct_bounds` validation, and argument-contract validation, requires an
    `"eh_frame_cfa"` splice whenever the target's FDE does not match the replacement's verified
    per-PC unwind table (`eh-frame-cfa-splice-required` otherwise), checks every splice's
    `expected_hex`, re-verifies the `"code"` splice and any `"eh_frame_cfa"` splice (exact
    `DW_CFA_nop` for frameless leaves; exact per-PC DWARF CFA + callee-saved restore equivalence
    against CIE + FDE for fixed-frame ELF64 Linux leaves), places only the author-committed
    `new_hex` bytes, re-derives `expected_output_sha256` byte-for-byte (`rederivation-mismatch`
    otherwise), runs post-splice hardening, writes atomically via temp file and `rename(2)`, and
    emits a reversible receipt with `whole_image_verified: false`, `arg_contract`,
    `empirical_contract`, `assumptions`, and `assurance_tier: "safety-only"`.
  - `native-patch-revert --elf <path> --manifest <path> --out <path>` verifies
    `expected_output_sha256` and every splice's `new_hex`, restores every `expected_hex`, verifies
    `sha256(reverted) === input_binary_sha256`, and writes atomically.
  - Preregistered differential fuzz gate (`zero native-patch-fuzz`, schema
    `zerolang-native-patch-fuzz-v1`) and strict 3-tier receipt assurance enforcement:
    - `zero native-patch-fuzz --elf <path> --manifest <path> --seed <u32> [--cases <n>]
      [--allow-reduced-cases] [--max-input <bytes>] [--require-namespaces] [--out <evidence.json>]`
      executes both `orig` (`unverified: true`) and verified `new` bytes in isolated `guest-exec` /
      AArch64 emulator runs on identical deterministic inputs placed strictly according to the
      manifest's ABI (`sysv`, `aapcs64`, `go-internal` on AArch64, `zerolang-leaf-v1`) and argument
      contract (`opaque-ints` across all ABI arg regs, `buf-len-to-u64`/`string-to-u64`, and
      `bytes-slice-to-u64` full `ptr/len/cap` triple; refusing unsupported conventions such as
      `go-abi0` or x86-64 `go-internal` fail-closed with `fuzz-unsupported-convention`), enforcing
      preregistered floor `PREREGISTERED_DIFF_FUZZ_MIN_CASES = 1,000,000` (refusing `< 1,000,000`
      with `fuzz-below-preregistered-floor` unless `--allow-reduced-cases` is passed, which leaves
      `preregistered_gate_met: false` and `seal_hmac_sha256: null`), strict `0` mismatches
      (shrinking any discrepancy to a minimized counterexample and exiting 1 with `fuzz-mismatch`),
      and `100%` replacement CFG basic-block coverage (staying armed until every CFG block is hit;
      `fuzz-incomplete-block-coverage` otherwise). Passing preregistered runs bind `abi` and
      `arg_contract_kind` into `evidence_sha256` and seal with `openEvaluatorKey()`.
    - `native-patch-apply` strictly enforces all three receipt tiers (`safety-only`,
      `differential-tested`, `proved-equivalent`): `"differential-tested"` requires a bound,
      evaluator-sealed `--fuzz-evidence <path>` meeting `cases_executed >= 1,000,000`,
      `mismatches === 0`, and `100%` block coverage (`assurance-evidence-required`,
      `fuzz-evidence-below-preregistered-floor`, `fuzz-evidence-binding-mismatch`,
      `fuzz-evidence-unsealed-or-forged`, `fuzz-evidence-incomplete-coverage`);
      `"proved-equivalent"` requires a bound, evaluator-sealed `--proof-evidence <path>`
      (`zerolang-native-patch-proof-v1`, `verdict: "proved"`). Unsealed or forged evidence is
      always rejected via constant-time `timingSafeEqual`.
  - SMT bit-vector equivalence proving (`zero prove --equiv-orig --elf <path> --manifest <path>
    [--out <proof.json>] [--solver auto|z3|bitwuzla|cvc5] [--timeout-ms <ms>] [--rlimit <n>]`, schema
    `zerolang-native-patch-proof-v1`):
    - Symbolically lifts both the target symbol's original bytes (`orig`) and the manifest's
      replacement bytes (`new`) from a single shared universally-quantified `QF_ABV` symbolic
      pre-state (`emitX64EquivOrigSmt2` / `emitArm64EquivOrigSmt2`), checks non-vacuity (`sat`),
      and proves `forall inputs . Out(new) == Out(orig)` across every acyclic return path pair
      (return register `rax`/`x0`, stack pointer `rsp`/`sp`, preserved callee-saved GPRs,
      symbolic safety obligations, and post-state non-stack memory).
    - On `unsat` across every pair, emits `verdict: "proved"` and writes an evaluator-keyed
      HMAC-SHA256-sealed `zerolang-native-patch-proof-v1` evidence document (binding `abi` and
      `arg_contract_kind`) to `--out <proof.json>` (atomically via `O_NOFOLLOW`) directly
      consumable by `native-patch-apply --proof-evidence`.
    - On `sat`, extracts concrete register assignments from `(get-value ...)` as
      `verdict: "counterexample"` (`prove-equiv-counterexample`, exit 1) and writes no proof file.
    - Loops, unmodeled opcodes, timeouts, and vacuous preconditions fail closed (`verdict: "unknown"`,
      exit 1).
  - Phase 3 new-segment call-site retargeting (`--placement new-segment [--allow-direct-callers-only]`):
    - Keeps the original function at `orig_va` 100% untouched (`orig-slot-must-stay-untouched` if any
      splice overlaps it), relocates the ELF64 Program Header Table into a new page-aligned `PF_R`
      `PT_LOAD` (`append_pages` `kind: "pht_ro"`, `flags: 4`) and places the replacement at `fast_va`
      in a new page-aligned `PF_R|PF_X` `W^X` `PT_LOAD` (`append_pages` `kind: "code_rx"`, `flags: 5`)
      strictly past `max(PT_LOAD.p_vaddr + max(p_filesz, p_memsz))` (lifting `elf-phdr-no-slot` and
      enforcing `.bss` non-overlap via `elf-bss-overlap` and `0x1000` x86-64 / `0x10000` AArch64
      alignment via `elf-page-size-unsupported`).
    - Audits `.dynsym`, `.rela.*`/`.relr.dyn`, `.init_array`/`.fini_array`/`.preinit_array`, and
      PC-relative `lea [rip+disp]`/`adr`/`adrp+add` instructions, failing closed with
      `target-address-taken` unless `--allow-direct-callers-only` (`direct_callers_only: true`) is
      explicitly declared.
    - Enumerates every direct incoming `call rel32`/`jmp rel32` (x86-64) or `bl imm26`/`b imm26`
      (AArch64) targeting `orig_va` (`kind: "call_site"` splices + 2 `kind: "elf_header"` splices
      for `e_phoff`/`e_phnum`) and verifies strict read-only guard discipline on every CFG path
      reaching any fallback tail-jump (`jmp orig_va`/`b orig_va`, refusing impure guards with
      `patch-fallback-guard-impure`).
    - `native-patch-revert` verifies all `append_pages` and inter-page zero padding, restores all
      `elf_header` and `call_site` splices, truncates back to `input_binary_bytes`, and verifies
      exact `sha256(reverted) === input_binary_sha256`.
- Foreign Mach-O 64-bit (`darwin-x86_64`, `darwin-aarch64`) Universal/Fat slice extraction, chained fixups, and opt-in ad-hoc resigning:
  - Universal/Fat Mach-O containers (`FAT_MAGIC = 0xcafebabe` and `FAT_MAGIC_64 = 0xcafebabf`, big-endian on disk per Apple `<mach-o/fat.h>`, capped at `32 MiB` with each thin slice capped at `16 MiB`) are rejected without an explicit `--arch <x86_64|arm64>` selector (`macho-universal-unsupported`). Passing `--arch` to `symbols`, `syscalls-inventory`, `disassemble`, `verify-leaf`, `infer-contract`, `verify-macho`, `macho-patch-check`, or `prove` with `--macho` validates every slice table entry (non-zero `nfat_arch <= 32`, alignment, in-bounds, non-overlapping, non-nested, non-duplicate, and inner `mach_header_64.cputype` matching `fat_arch.cputype`) and extracts the requested thin slice, reporting `fat_slice: { container_sha256, slice_offset, slice_size, available_arches }` on inspection/verification payloads and `extracted_from_fat: true`, `fat_container_sha256` on patch payloads. Passing `--arch` on a thin Mach-O verifies that its `cputype` matches (`macho-arch-mismatch` otherwise).
  - `LC_DYLD_CHAINED_FIXUPS` supports `DYLD_CHAINED_PTR_START_MULTI` (`0x8000`) overflow start lists terminated by `DYLD_CHAINED_PTR_START_LAST` (`0x8000`) per Apple `<mach-o/fixup-chains.h>`, walking every start offset through the same work cap, non-zero bind addend refusal (`macho-nonzero-bind-addend`), and executable-segment fixup refusal (`macho-exec-fixup-refused`) as single-start pages.
  - `zero verify-macho --require-code-signature` verifies every CodeDirectory SHA-256 or SHA-1 page hash over `0 .. codeLimit` (`macho-invalid-code-signature` on any mismatch).
  - `zero macho-patch-check` never mutates bytes outside the target symbol span (`outside_span_mutations: 0`) and never strips or replaces an existing code signature unless `--ad-hoc-resign` is explicitly passed. With `--ad-hoc-resign`, it strips any prior signature (including Developer ID CMS blobs, Team IDs, and entitlements), updates `__LINKEDIT` and `LC_CODE_SIGNATURE` before hashing, emits a fresh pure-TypeScript `CS_ADHOC` (`nSpecialSlots = 0`, 4 KiB SHA-256 page hashes, CodeDirectory `0x20400`) SuperBlob, self-verifies all page hashes, and records `ad_hoc_resigned: true`, `ad_hoc_resigned_identity_stripped: true`, `previous_code_signature`, `code_signature`, and the exact `outside_span_mutations` byte count.
- Whole-image checked linking (`checked_linking`) and optional `secret_interface` range annotations:
  - `project.json` code ranges (`kind !== "data"`) may declare an optional closed-key `secret_interface` object: `{ accepts_secret: boolean, passes_secret?: boolean, secret_callees?: string[], requires_ct?: boolean, requires_secret_erasure?: boolean }`. Unknown keys, non-code targets in `secret_callees`, or `secret_interface` on a `data` range are refused (`project-invalid`). `secret_interface` declares cross-boundary interface obligations and never grants `ct_timing` or `secret_erasure` proof axes on its own.
  - Whole-image checked linking decomposes the call graph into strongly connected components in bottom-up condensation DAG order (callees before callers) and emits `sccs`, `per_range_worst_case_stack_bytes`, and `worst_case_stack_bytes` alongside `effective_image_axes`, `invalidated_axes`, and `per_range_effective_axes`.
  - Every cyclic SCC must carry a single shared non-empty `measure_id` and explicit non-negative safe integer `rank_decrease >= 0` on every intra-SCC edge (`0` = proved non-increasing relay edge; `undefined` = unproved, refused as `unranked-call-cycle`), and its zero-decrease subgraph (`rank_decrease === 0`) must be acyclic.
  - Worst-case SCC stack includes base activation, external callee SCCs, non-tail calls, and longest zero-decrease stretches across `0 .. max_depth` nested strictly-decreasing call steps (every edge with `rank_decrease >= 1` consumes 1 call-depth step regardless of source-measure decrement magnitude). Only all-tail cyclic SCCs qualify for constant stack without `max_depth`; any non-tail cyclic SCC requires a matching `max_depth` across all SCC members (`stack-budget-exceeded` when missing, mismatched, or exceeding a declared stack budget).
  - Exceeding checked-linking graph range, edge, table-target, recursion-depth, or SCC DP work caps fails closed with `linking-budget-exceeded`.





