# Experimental: hex-index

`hex-index` provides read-only indexing, search, slicing, and scoped check output for `.hex` source files across `linux-x86_64`, `linux-aarch64`, `wasm32`, and `wasm64`.

No command in `hex-index` writes, modifies, or moves bytes. Every command decodes code spans through both the primary decoder and the cross-check decoder and refuses input it cannot decode or prove.

## Enabling the feature

Pass `--experimental=hex-index` before or after the subcommand, or set `ZERO_EXPERIMENTAL=hex-index`. Comma-separated lists and repeated `--experimental=` flags are supported by the experimental registry (`docs/experimental/README.md`). The `=` is required.

Without an opt-in, `zero index`, `zero search`, and `zero slice` exit with status `2` as unknown commands, `--scope` is inactive, and `--help` / `--help --json` remain unchanged.

With `--experimental=hex-index`, `--help` appends an `Experimental:` section listing `zero index`, `zero search`, and `zero slice`, and `--help --json` adds a `hex-index` entry under `experimental`.

## Targets

Use `--target <id>` to select the target architecture. The default target is `linux-x86_64`.

| Architecture | Accepted `--target` values |
| --- | --- |
| x86-64 Linux | `linux-x86_64`, `x86-64`, `x86_64` |
| AArch64 Linux | `linux-aarch64`, `arm64`, `aarch64` |
| WebAssembly (32-bit) | `wasm32`, `wasm32-core`, `wasm32-wasi`, `wasm32-browser` |
| WebAssembly (Memory64) | `wasm64`, `wasm64-core`, `wasm64-browser` |

Unknown targets exit with status `2`. If an ELF64 header at offset `0` declares an `e_machine` value that disagrees with `--target`, the command fails with `target-mismatch` and exits with status `1`.

## Commands

All commands print one-line JSON to `stdout` with `"experimental":"hex-index"` attached by the registry framework. Both `;` and `#` comments and `# word-order: le32` declarations are parsed.

Exit codes:

- `0`: command succeeded
- `1`: input refused (parse error, decode failure, cross-check disagreement, target mismatch, or selector not found)
- `2`: usage error (missing flag, invalid flag value, symlink or unreadable file, or invalid `--experimental` flag)

### `zero index`

```sh
zero --experimental=hex-index index --file <path> [--target <id>] [--base <offset>]
```

Parses and decodes all code spans in `<path>` and emits one entry per routine.

Each routine entry reports:

- `name`: entry label name, WebAssembly export name, `_start` for an ELF64 entry point, or `sub_<hex>` / `func_<n>`
- `funcIndex` and `exports`: WebAssembly function index and export names (`null` and `[]` for native targets)
- `span`: `startLine`, `endLine`, `startOffset`, `endOffset`, `bytes`, and `instructions`
- `tokens` and `chars`: deterministic token estimate and character count for the routine's source lines
- `callers` and `callees`: direct call and tail-call edges between routines, plus `indirect` for indirect calls and external names for imported WebAssembly functions
- `registers`: canonical registers read and written (`read`, `written`), or `local.<n>` and `global.<n>` for WebAssembly
- `stack`: `touched`, `minDelta`, `maxDelta`, `netDelta`, and `usesFrame`
- `memory`: `reads`, `writes`, `readCount`, `writeCount`, `bases`, and `ripRelative`
- `syscalls`: each `syscall` (x86-64), `svc` (arm64), or WASI import call (wasm32) with `offset`, `line`, `instruction`, resolved `number` (when a constant load dominates the call inside the same basic block, else `null`), and canonical `name` (or `null`)
- `internalLabels`: labels defined inside the routine after its entry offset

Routine boundaries on native targets are placed at code-span starts, direct call targets, and labeled instructions that follow a `ret` outside any forward intra-span branch. On WebAssembly modules, each defined code body is one routine.

### `zero search`

```sh
zero --experimental=hex-index search --file <path> [--target <id>] [--base <offset>] [filters...] [--limit <n>] [--context <n>]
```

Searches `<path>` without returning the whole file. Supply at least one filter. Multiple filters combine with logical AND.

Filters:

- `--query <text>` (alias `--text`): case-insensitive substring match against source lines, labels, and routine names
- `--label <text>`: restrict matches to routines whose name, export, or internal label contains `<text>`
- `--mnemonic <name>` (alias `--op`): match decoded instructions by mnemonic or instruction class
- `--bytes <hex>`: match an exact sequence of hex byte pairs
- `--reg <name>` (alias `--register`): match instructions that read or write a canonical register (or `local.<n>` / `global.<n>`)
- `--syscall <name-or-number>`: match instructions invoking a syscall by name, number, or `any`
- `--calls <routine>`: restrict matches to routines that call `<routine>`
- `--called-by <routine>`: restrict matches to routines called by `<routine>`
- `--comment <text>`: case-insensitive substring match in `;` or `#` comments

Output options:

- `--limit <n>`: maximum matches returned (default `50`, maximum `500`)
- `--context <n>`: surrounding source lines per match (default `0`, maximum `20`)

### `zero slice`

```sh
zero --experimental=hex-index slice --file <path> [--target <id>] [--base <offset>] (<selector>) [--context <n>] [--with-disasm] [--raw]
```

Extracts a single routine, label block, line range, or byte range from `<path>` verbatim. Pass exactly one selector:

- `--routine <name>`: extract the routine named `<name>` (or WebAssembly export name)
- `--label <name>`: extract the routine or internal label block named `<name>`
- `--lines <start>..<end>` (or `<n>`): extract 1-based inclusive source lines
- `--range <start>..<end>` (aliases `--offset`, `--bytes`): extract all lines overlapping byte offsets `[start, end)` in decimal or `0x` hex

Output options:

- `--context <n>`: extra lines before and after the selected span (default `0`, maximum `50`)
- `--with-disasm`: include a `lines` array with per-line offsets, hex bytes, comments, and decoded mnemonics
- `--raw`: print only the exact selected `.hex` text to `stdout`

## Scoped check output (`--scope`)

The check commands accept `--scope <spec>` when `--experimental=hex-index` is enabled:

- `zero lint`
- `zero lint-offsets`
- `zero verify-leaf`
- `zero verify-wasm-leaf`
- `zero verify-elf`
- `zero validate-wasm`

Accepted `<spec>` forms:

- Byte range: `0x1100..0x1234`, `100..200`, or `bytes:0x10..0x40`
- Line range: `lines:10..50`, `L10..L50`, or `L10` (for `.hex` text inputs)
- Routine, label, or ELF range name: `<name>` or `routine:<name>`

Behavior:

1. The full check always runs on the entire artifact. No invariant is skipped or weakened.
2. The exit code matches an unscoped run.
3. Printed output contains findings for the edited span plus every error or refusal anywhere else in the artifact. Passing details and non-failing advisories outside the edited span are omitted, and the `scope` object reports `fullCheckRan: true`, `brokenElsewhere`, and omitted counts. A scoped `verify-wasm-leaf` report keeps the `abiGrant` object, so a scoped pass still names the entry leaf `(ptr, len)` precondition it assumed, and `--no-abi-grant` turns that precondition off the same way it does unscoped.
4. Invalid `--scope` syntax exits with status `2`. An unresolved routine, label, or range name exits with status `1` (`scope-not-found`). A flag the command does not read also exits with status `2`, exactly as it does unscoped, and a refusal that ends the run before verification still carries the empty `abiGrant`.
