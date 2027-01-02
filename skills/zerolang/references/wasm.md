# WebAssembly targets and examples

## Target summary

| Target | ABI & memory | Trap slack | Profiles | Runtime |
| --- | --- | --- | --- | --- |
| `wasm32-core`, `wasm32-wasi`, `wasm32-browser` | Exported functions, explicit memory `max` (`flags=0x01`) | `0x00` (`unreachable`) | `zerolang-wasm32-leaf-v1`, `zerolang-wasm32-simd-v1`, `zerolang-wasm32-wasi-v1`, `zerolang-wasm32-browser-v1` | Built-in interpreter |
| `wasm64-core`, `wasm64-browser` | Memory64 (`i64` linear memory, explicit `max`, `flags=0x05`, up to 4 GiB) | `0x00` (`unreachable`) | `zerolang-wasm64-leaf-v1`, `zerolang-wasm64-simd-v1`, `zerolang-wasm64-browser-v1` | Built-in interpreter (64 MiB default, 4 GiB `--max-memory` cap) |
| `wasm32-core-threads`, `wasm32-browser-threads`, `wasm64-core-threads`, `wasm64-browser-threads` | Shared memory (`0x03`/`0x07`, explicit `max`; opt-in on `*-core-threads`, required on `*-browser-threads`) + 67 `0xfe` atomics; module-only `verify-wasm-leaf --wasm` (`--assume-leaf-abi`, `--ptr-align`, `--worker-only`, `race_freedom: "not-checked"`) | `0x00` (`unreachable`) | `zerolang-wasm32-threads-v1`, `zerolang-wasm32-browser-threads-v1`, `zerolang-wasm64-threads-v1`, `zerolang-wasm64-browser-threads-v1` | Built-in interpreter (`--workers`, `--thread-plan`, `--schedule`, `--detect-races`) |

- Pass `--target <id>` to hex tools (`fmt`, `fmt --fix-sizes`, `lint`, `lint-offsets`, `offset propose`, `index`, `search`, `slice`) and checks (`validate-wasm`, `verify-wasm-leaf`), and run modules with `trace`, `fuzz --wasm`, `profile --wasm`, and `test --threads`.
- Unprofiled `validate-wasm` refuses Memory64 and shared memories (`wasm-invalid-limits`). On threads targets, `verify-wasm-leaf` requires `--wasm` (raw `--hex`/`--file` bodies are refused as `target-not-implemented`).
- Refused: `wasm64-wasi`, `wasi-threads`, `table64`, shared tables, multi-memory, `memory.grow` on `wasm64-*`, and `zero coverage` on threads targets. Project commands (`new`, `create`, `edit`, `write`, `verify --project`, `test --project`) and native commands (`infer-contract`, `run-leaf`, `trace-leaf`, `lsp`) do not accept WebAssembly targets.
- **Bounded waits on WebAssembly Threads:** never pass a negative (infinite) timeout to `memory.atomic.wait32`/`wait64`. Clamp timeout to `0..1000000000` ns, re-check the condition with `i32/i64.atomic.load` in a bounded retry loop, and declare browser-threads modules `--worker-only` (and `--blocking-context worker` under `prove --concurrency-model interference-havoc`). See `catalog/wasm/bounded_wait32@0.0.0`.
- **Opt-in bounded recursion (`verify-wasm-leaf --recursion`):** call cycles fail closed (`call-cycle`) by default. Pass `--recursion <paramIdx>:<maxDepth>[,hi=<idx>][,max-measure=<N>][,max-work=<N>]` to certify direct/mutual recursion with strict measure decrease (`-c`, `shr_u`, `div_u >= 2`, or `hi - lo` with overflow-safe `lo + ((hi - lo) >>> 1)`), guarded caller locals, SIMD/prefixed ops (`0xfc`/`0xfd`/`0xfe`), explicit `max-work` for branching tree recursion, and O(1)-stack all-tail cycles when combined with `--wasm-features tail-call`.

## wasm32 example (47 B `add(i32, i32) -> i32`)

```text
0000: 00 61 73 6d           ; magic \0asm
0004: 01 00 00 00           ; version 1
0008: 01 07                 ; type section
000a: 01 60 02 7f 7f 01 7f  ; (i32, i32) -> i32
0011: 03 02                 ; function section
0013: 01 00                 ; func 0 -> type 0
0015: 05 04                 ; memory section
0017: 01 01 01 01           ; 1 memory, min 1, max 1
001b: 07 07                 ; export section
001d: 01 03 61 64 64 00 00  ; export "add" -> func 0
0024: 0a 09                 ; code section
0026: 01 07                 ; 1 body, 7 bytes
0028: 00 20 00 20 01 6a 0b  ; 0 locals, local.get 0, local.get 1, i32.add, end
```

```sh
zero fmt --target wasm32-core --file add.hex --check
zero lint --target wasm32-core --file add.hex
zero pack --file add.hex --out add.wasm
zero validate-wasm --wasm add.wasm --target wasm32-core
zero verify-wasm-leaf --wasm add.wasm --target wasm32-core
zero trace --wasm add.wasm --invoke add --arg i32:2 --arg i32:40
```

## wasm64 example (47 B `add(i64, i64) -> i64`)

```text
0000: 00 61 73 6d           ; magic \0asm
0004: 01 00 00 00           ; version 1
0008: 01 07                 ; type section
000a: 01 60 02 7e 7e 01 7e  ; (i64, i64) -> i64
0011: 03 02                 ; function section
0013: 01 00                 ; func 0 -> type 0
0015: 05 04                 ; memory section
0017: 01 05 01 01           ; 1 memory64, min 1, max 1
001b: 07 07                 ; export section
001d: 01 03 61 64 64 00 00  ; export "add" -> func 0
0024: 0a 09                 ; code section
0026: 01 07                 ; 1 body, 7 bytes
0028: 00 20 00 20 01 7c 0b  ; 0 locals, local.get 0, local.get 1, i64.add, end
```

```sh
zero fmt --target wasm64-core --file add64.hex --check
zero pack --file add64.hex --out add64.wasm
zero validate-wasm --wasm add64.wasm --target wasm64-core
zero verify-wasm-leaf --wasm add64.wasm --target wasm64-core
zero trace --wasm add64.wasm --invoke add --arg i64:2 --arg i64:40
```
