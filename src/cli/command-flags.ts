/**
 * The flags each command reads, without the leading `--`. A command that is not listed
 * refuses unknown flags in its own argument loop (`run-leaf`, `trace-leaf`, `run-elf`,
 * `fuzz`, `trace`, and `coverage`), or takes no arguments (`mcp`). Every listed command
 * also accepts `--json`.
 */
const COMMAND_FLAGS: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  ["verify", ["project", "layout", "max-bss-bytes", "max-image-bytes", "cet", "bti-pac", "indirect-targets", "source", "range", "require-guard-gaps", "full", "trust-local-receipt", "jobs", "cache-dir", "memory-subregions", "memory-subregions-file", "compact", "no-compact"]],
  ["audit", ["project", "source", "range", "fuzz-report", "max-image-bytes", "compact", "no-compact"]],
  ["verify-leaf", ["hex", "file", "elf", "pe", "macho", "arch", "symbol", "symbol-va", "abi", "signature", "caller-stack-bytes", "calls", "elf-calls", "caller-va", "target", "profile", "max-leaf-bytes", "contract", "rodata-hex", "rodata-va", "code-va", "full", "cache-dir", "scope", "second-checker", "compact", "no-compact"]],
  ["infer-contract", ["hex", "file", "elf", "pe", "macho", "arch", "symbol", "symbol-va", "abi", "signature", "caller-stack-bytes", "target", "profile", "id", "overrides", "calls", "caller-va"]],
  ["symbols", ["elf", "pe", "macho", "arch", "wasm", "match", "extract", "symbol-va", "out", "raw", "wasm-features", "compact", "no-compact"]],
  ["syscalls-inventory", ["elf", "pe", "macho", "arch", "wasm", "component", "match", "wasm-features", "compact", "no-compact"]],
  ["inspect-elf", ["elf", "target", "match", "symbol", "symbol-va", "abi", "profile", "caller-stack-bytes", "max-leaf-bytes", "max-symbols", "no-leaf-audit", "require-hardening", "compact", "no-compact"]],
  ["native-patch-check", ["elf", "symbol", "symbol-va", "replacement", "hex", "target", "placement", "allow-direct-callers-only", "profile", "abi", "signature", "contract-justification", "clobber-basis", "extra-clobbers", "clobber-justification", "struct-bounds", "compact", "no-compact"]],
  ["native-patch-fuzz", ["elf", "manifest", "seed", "cases", "allow-reduced-cases", "max-input", "require-namespaces", "out", "compact", "no-compact"]],
  ["native-patch-apply", ["elf", "manifest", "out", "receipt", "fuzz-evidence", "proof-evidence", "compact", "no-compact"]],
  ["native-patch-revert", ["elf", "manifest", "out", "compact", "no-compact"]],
  ["verify-pe", ["pe", "allow-apis", "require-hardening", "compact", "no-compact"]],
  ["pe-patch-check", ["pe", "symbol", "symbol-va", "replacement-hex", "abi", "signature", "caller-stack-bytes", "out", "compact", "no-compact"]],
  ["verify-macho", ["macho", "arch", "allow-syscalls", "allow-frameworks", "require-code-signature", "compact", "no-compact"]],
  ["macho-patch-check", ["macho", "arch", "symbol", "symbol-va", "replacement-hex", "abi", "signature", "caller-stack-bytes", "ad-hoc-resign", "out", "compact", "no-compact"]],
  ["verify-wasm-leaf", ["hex", "file", "wasm", "target", "profile", "func", "calls", "params", "results", "memory-pages", "memory-subregions", "memory-subregions-file", "assume-leaf-abi", "ptr-align", "worker-only", "recursion", "check-race-freedom", "ownership", "allow-bounded-memory-grow", "allow-unbounded-memory", "max-func-bytes", "max-module-bytes", "host-imports-file", "wasi-grant", "wasm-features", "patch-mode", "allow-import", "struct-bounds", "struct-bounds-file", "full", "cache-dir", "scope"]],
  ["verify-elf", ["elf", "file", "project", "layout", "target", "profile", "allow-syscalls", "max-bss-bytes", "max-image-bytes", "cet", "bti-pac", "indirect-targets", "require-guard-gaps", "full", "cache-dir", "scope"]],
  ["validate-wasm", ["wasm", "hex", "file", "component", "target", "profile", "require-padded", "no-simd", "allow-bounded-memory-grow", "allow-unbounded-memory", "max-module-bytes", "host-imports-file", "wasi-grant", "wasm-features", "scope"]],
  ["catalog validate", ["dir", "contract", "wasm-features", "help"]],
  ["catalog verify", ["dir", "contract", "hex", "wasm-features", "help"]],
  ["catalog place", ["project", "bundle", "id", "catalog-dir", "range", "with-deps", "dep-range", "compact", "no-compact", "help"]],
  ["catalog search", ["catalog-dir", "target", "profile", "domain", "q", "limit", "compact", "no-compact", "help"]],
  ["catalog show", ["catalog-dir", "id", "target", "hex", "out", "compact", "no-compact", "help"]],
  ["catalog dependents", ["catalog-dir", "digest", "id", "compact", "no-compact", "help"]],
  ["create", ["template", "target", "abi", "range", "leaf", "leaf-file", "allow-syscalls", "max-image-bytes", "intent-file", "tests-file", "compact", "no-compact"]],
  ["init", ["template", "target", "abi", "range", "leaf", "leaf-file", "allow-syscalls", "max-image-bytes", "intent-file", "tests-file", "compact", "no-compact"]],
  ["new", ["template", "target", "abi", "range", "leaf", "leaf-file", "allow-syscalls", "max-image-bytes", "intent-file", "tests-file", "compact", "no-compact"]],
  ["observe", ["project", "range", "flow", "compact", "no-compact"]],
  ["read", ["project", "range", "flow", "compact", "no-compact"]],
  ["edit", ["project", "range", "offset", "expected", "new", "compact", "no-compact"]],
  ["write", ["project", "range", "leaf-hex", "leaf", "leaf-file", "intent-file", "tests-file", "compact", "no-compact"]],
  ["test", [
    "project", "range", "source", "max-bss-bytes", "scripts", "dir", "timeout-ms", "coverage", "coverage-dir",
    "threads", "wasm", "hex", "invoke", "arg", "mem-write", "mem-dump",
    "schedule", "schedule-seed", "quantum", "ns-per-step", "fuel", "max-memory",
    "abort-on-trap", "main-thread-no-wait", "detect-races", "explore-races", "max-schedules", "wasm-features", "compact", "no-compact",
    "diff", "rev-a", "rev-b", "a", "b", "input", "input-file", "cases-file",
    "unverified", "allow-cmd-oracle", "target", "max-cases",
  ]],
  ["revisions", ["project", "compact", "no-compact"]],
  ["receipt", ["project", "compact", "no-compact"]],
  ["rollback", ["project", "to", "compact", "no-compact"]],
  ["lint-offsets", ["file", "base", "target", "wasm-features", "scope", "compact", "no-compact"]],
  ["fmt", ["file", "check", "target", "no-decode", "fix-sizes", "profile", "require-padded", "wasm-features", "compact", "no-compact"]],
  ["lint", ["file", "elf", "symbol", "symbol-va", "base", "target", "wasm-features", "scope", "compact", "no-compact"]],
  ["disassemble", ["hex", "file", "elf", "pe", "macho", "arch", "wasm", "symbol", "symbol-va", "func", "base", "target", "wasm-features", "raw", "compact", "no-compact"]],
  ["index", ["file", "target", "base", "limit", "with-disasm", "wasm-features", "raw", "compact"]],
  ["search", ["file", "target", "base", "query", "text", "label", "mnemonic", "op", "bytes", "reg", "register", "syscall", "calls", "called-by", "comment", "reads-mem", "writes-mem", "limit", "context", "wasm-features", "raw", "compact"]],
  ["slice", ["file", "target", "base", "routine", "label", "lines", "range", "offset", "bytes", "context", "with-disasm", "wasm-features", "raw", "compact"]],
  ["lsp", ["target", "with-proofs", "cache-dir", "timeout-ms"]],
  ["profile", ["file", "perf-input", "load-va", "top", "wasm", "invoke", "source", "stdin", "stdin-hex", "fuel", "timeout-ms", "max-memory", "max-depth", "arg", "argv", "fixture-dir", "wasi-test-seed", "stdout-cap", "stderr-cap", "wasm-features", "sched-input", "worker-filter", "stall-threshold-us", "layout-check", "layout-input", "layout-offsets", "repeats", "threshold-pct", "target", "no-namespaces", "elf", "sample-hz", "sample-every", "max-samples", "allow-syscalls"]],
  ["trace-elf", ["elf", "elf-mode", "guard-heap", "project", "unverified", "target", "allow-syscalls", "allow-no-namespaces", "arg", "stdin", "stdin-hex", "break", "watch", "break-syscall", "step-from", "max-steps", "peek", "stack-words", "stack-bytes", "timeout-ms", "cpu-ms", "rss-bytes", "full-steps", "predict"]],
  ["pack", ["file", "out", "executable", "compact", "no-compact"]],
  ["skills", ["all"]],
  ["host-features", []],
  ["project-abi", ["project", "abi", "compact", "no-compact"]],
  ["project-range", ["project", "add", "offset", "capacity", "kind", "max-image-bytes", "compact", "no-compact"]],
  ["project-syscalls", ["project", "allow-syscalls", "compact", "no-compact"]],
  ["offset", ["project", "range", "file", "at", "expected", "new", "target", "wasm-features", "compact", "no-compact"]],
  ["wasm-patch-check", ["wasm", "fingerprint", "replacement", "fallback-call-placeholder", "target"]],
  ["spec-check", ["spec", "contract", "target"]],
  ["spec-fmt", ["spec", "contract", "hints", "target", "compact"]],
  ["spec-parse", ["expr", "input", "spec", "contract", "target"]],
  ["spec-eval", ["spec", "contract", "target", "cases", "max-iters"]],
  [
    "spec-strength",
    ["spec", "contract", "target", "hints", "solver", "rlimit", "timeout-ms", "allow-relational", "require-trusted-solver", "json"],
  ],
  [
    "prove",
    [
      "abi", "arch", "blocking-context", "cache-dir", "cache-max-mb", "callee", "callee-key", "callee-tail",
      "caller-stack-bytes", "clear-cache", "code-va", "concurrency-model", "contract", "crosscheck-solver",
      "ct-model", "dir", "elf", "emit-smt2", "equiv-orig", "fp-model", "fragment-exit", "func", "hex", "hints",
      "jobs", "length", "macho", "manifest", "mode", "no-cache", "no-persistent-z3", "offset", "out", "ownership", "pe", "profile",
      "rely-guarantee", "require-trusted-solver", "rlimit", "rodata-hex", "rodata-va", "routine", "seed", "signature", "smt-only",
      "solver", "spec", "symbol", "symbol-va", "target", "timeout-ms", "wasm", "wasm-features",
    ],
  ],
  [
    "prove-all",
    [
      "arch", "cache-dir", "cache-max-mb", "crosscheck-solver", "dir", "fail-fast", "format",
      "jobs", "manifest", "no-cache", "no-persistent-z3", "rlimit", "solver", "target", "timeout-ms",
    ],
  ],
  ["scaffold", ["arch", "contract", "dir", "hex", "length", "offset", "profile", "routine", "spec", "target"]],
  [
    "verify-receipt",
    [
      "allow-conditional", "arch", "code-va", "contract", "dir", "expected-statement-id", "hex", "hints",
      "hw-attestation", "hw-attestation-clock-utc", "hw-attestation-keyring", "key", "no-cache-hit",
      "policy", "receipt", "require-bti", "require-ct",
      "require-dit", "require-functional", "require-ibt", "require-secret-erasure",
      "require-shstk", "require-trusted-solver", "rodata-hex", "rodata-va", "routine", "spec", "wasm",
    ],
  ],
]);

/** Returns the known flags for `command` (without leading `--`), or `null` if self-checked. */
export function knownFlagsFor(command: string): readonly string[] | null {
  const known = COMMAND_FLAGS.get(command);
  return known === undefined ? null : known;
}

/** The usage message for the first flag in `args` that `command` does not read, or `null`. */
export function unknownFlagMessage(command: string, args: readonly string[]): string | null {
  const known = COMMAND_FLAGS.get(command);
  if (known === undefined) return null;
  for (const arg of args) {
    if (arg.startsWith("--") === false) continue;
    const eq = arg.indexOf("=");
    const name = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
    if (name !== "json" && known.indexOf(name) < 0) {
      return command + " has no flag --" + name;
    }
  }
  return null;
}
