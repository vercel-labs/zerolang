/**
 * The flags each command reads, without the leading `--`. A command that is not listed
 * refuses unknown flags in its own argument loop (`run-leaf`, `trace-leaf`, `run-elf`,
 * `fuzz`, `trace`, and `coverage`), or takes no arguments (`mcp`). Every listed command
 * also accepts `--json`.
 */
const COMMAND_FLAGS: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  ["verify", ["project", "layout", "max-bss-bytes", "cet", "bti-pac", "indirect-targets", "source", "range", "require-guard-gaps", "full", "memory-subregions", "memory-subregions-file", "compact"]],
  ["audit", ["project", "source", "range", "fuzz-report"]],
  ["verify-leaf", ["hex", "file", "elf", "symbol", "symbol-va", "abi", "signature", "caller-stack-bytes", "calls", "caller-va", "target", "profile", "contract", "rodata-hex", "rodata-va", "code-va", "scope", "compact"]],
  ["verify-leaf --target darwin-aarch64", ["hex", "file", "target", "profile", "compact"]],
  ["infer-contract", ["hex", "file", "elf", "symbol", "symbol-va", "abi", "signature", "caller-stack-bytes", "target", "profile", "id", "overrides", "calls", "caller-va"]],
  ["symbols", ["elf", "match"]],
  ["verify-wasm-leaf", ["hex", "file", "wasm", "target", "profile", "func", "calls", "params", "results", "memory-pages", "memory-subregions", "memory-subregions-file", "assume-leaf-abi", "ptr-align", "worker-only", "scope"]],
  ["verify-elf", ["elf", "project", "layout", "max-bss-bytes", "cet", "bti-pac", "indirect-targets", "require-guard-gaps", "scope"]],
  ["verify-macho", ["macho"]],
  ["run-macho", ["project", "stdin", "stdin-hex"]],
  ["validate-wasm", ["wasm", "hex", "file", "target", "profile", "require-padded", "no-simd", "scope"]],
  ["catalog validate", ["dir", "contract"]],
  ["catalog verify", ["dir", "contract", "hex"]],
  ["catalog place", ["project", "bundle", "range"]],
  ["catalog search", ["catalog-dir", "target", "profile", "domain", "q", "limit"]],
  ["catalog show", ["catalog-dir", "id", "target", "hex", "out"]],
  ["create", ["template", "target", "abi", "range", "leaf", "intent-file", "tests-file"]],
  ["init", ["template", "target", "abi", "range", "leaf", "intent-file", "tests-file"]],
  ["new", ["template", "target", "abi", "range", "leaf", "intent-file", "tests-file"]],
  ["observe", ["project", "range", "flow"]],
  ["read", ["project", "range", "flow"]],
  ["edit", ["project", "range", "offset", "expected", "new"]],
  ["write", ["project", "range", "leaf-hex", "leaf", "leaf-file", "intent-file", "tests-file"]],
  ["test", [
    "project", "range", "scripts", "dir", "timeout-ms", "coverage", "coverage-dir",
    "threads", "wasm", "hex", "invoke", "arg", "mem-write", "mem-dump",
    "schedule", "schedule-seed", "quantum", "ns-per-step", "fuel", "max-memory",
    "abort-on-trap", "main-thread-no-wait", "detect-races",
  ]],
  ["revisions", ["project"]],
  ["receipt", ["project"]],
  ["rollback", ["project", "to"]],
  ["lint-offsets", ["file", "base", "target", "scope", "compact"]],
  ["fmt", ["file", "check", "target", "fix-sizes", "profile", "require-padded"]],
  ["lint", ["file", "base", "target", "scope", "compact"]],
  ["index", ["file", "target", "base", "limit", "raw", "compact"]],
  ["search", ["file", "target", "base", "query", "text", "label", "mnemonic", "op", "bytes", "reg", "register", "syscall", "calls", "called-by", "comment", "reads-mem", "writes-mem", "limit", "context", "raw", "compact"]],
  ["slice", ["file", "target", "base", "routine", "label", "lines", "range", "offset", "bytes", "context", "with-disasm", "raw", "compact"]],
  ["lsp", ["target"]],
  ["profile", ["file", "perf-input", "load-va", "top", "wasm", "invoke", "source", "stdin", "stdin-hex", "fuel", "timeout-ms", "max-memory", "max-depth", "arg"]],
  ["pack", ["file", "out", "executable"]],
  ["skills", ["all"]],
  ["host-features", []],
  ["project-abi", ["project", "abi"]],
  ["offset", ["project", "range", "file", "at", "expected", "new", "target"]],
]);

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
