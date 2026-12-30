import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const SH2_BUNDLES: readonly string[] = [
  "is_quote_char",
  "is_glob_char",
  "is_blank",
  "is_special_param",
  "is_var_start",
  "skip_blanks",
  "is_assignment_word",
  "is_io_number",
  "heredoc_op_len",
];

type ArchKind = "x64" | "arm64" | "wasm32";

function isHostUnavailable(error: string): boolean {
  return (
    error === "unsupported-host" ||
    error === "guest-exec-missing" ||
    error === "host-arch-mismatch" ||
    error === "unprivileged-userns-blocked" ||
    error === "seccomp-unavailable" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Available: boolean | null = null;

function activeArches(): readonly ArchKind[] {
  if (cachedX64Available === null) {
    const reply = runGuest({
      code: Uint8Array.from([0x31, 0xc0, 0xc3]),
      stdin: new Uint8Array(0),
      limits: GUEST_LIMITS,
      maxInput: 4096,
      trace: false,
      maxSteps: 0,
      unverified: true,
      requireNamespaces: true,
      targetArch: "linux-x86_64",
    });
    if (reply.error === "" && reply.run.outcome === "returned") {
      cachedX64Available = true;
    } else if (isHostUnavailable(reply.error)) {
      cachedX64Available = false;
    } else {
      assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
    }
  }
  return cachedX64Available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];
}

function loadCode(name: string, arch: ArchKind): Uint8Array {
  const subdir = arch === "x64" ? "x86_64" : arch;
  const relHex = `catalog/sh/${name}@0.0.0/${subdir}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
}

function callInt(arch: ArchKind, name: string, arg: number): number {
  const code = loadCode(name, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const res = callExport(inst.instance, name, [i32Val(arg | 0)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const regName = arch === "arm64" ? "x0" : "rdi";
  const reply = runGuest({
    code,
    stdin: new Uint8Array(64),
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs: { [regName]: "0x" + (arg >>> 0).toString(16) },
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${name}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function callBuf(arch: ArchKind, name: string, bufHex: string): number {
  const buf = Uint8Array.from(Buffer.from(bufHex, "hex"));
  const code = loadCode(name, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    inst.instance.memories[0]!.bytes.set(buf, 16);
    const res = callExport(inst.instance, name, [i32Val(16), i32Val(buf.length)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const regs: Record<string, string> =
    arch === "arm64"
      ? { x0: "input+0x0", x1: "0x" + buf.length.toString(16) }
      : { rdi: "input+0x0", rsi: "0x" + buf.length.toString(16) };
  const reply = runGuest({
    code,
    stdin: buf,
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${name}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

test("Area 22 sh-2 catalog validation: all 19 catalog/sh/ bundles validate in v3 layout and pass qualifyCatalog", () => {
  const entries = readdirSync(join(ROOT, "catalog/sh")).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 19);
  for (const entry of entries) {
    const rel = `catalog/sh/${entry}`;
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `validateBundleDir failed for ${rel}: ${v.message}`);
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
      schema: string;
      arches: Record<string, unknown>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    assert.ok(m.arches.x86_64 && m.arches.arm64 && m.arches.wasm32, `missing arch in ${rel}`);
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("Area 22 sh-2 POSIX shell extra routines cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "is_quote_char", 0x22), 1);
    assert.equal(callInt(arch, "is_glob_char", 0x2a), 1);
    assert.equal(callInt(arch, "is_blank", 0x09), 1);
    assert.equal(callInt(arch, "is_special_param", 0x3f), 1);
    assert.equal(callInt(arch, "is_var_start", 0x5f), 1);

    assert.equal(callBuf(arch, "skip_blanks", "2009206563686f"), 3);
    assert.equal(callBuf(arch, "is_assignment_word", "504154483d2f62696e"), 1);
    assert.equal(callBuf(arch, "is_io_number", "3130"), 1);
    assert.equal(callBuf(arch, "heredoc_op_len", "3c3c2d454f46"), 3);
  }
});

test("Area 22 sh-2: all 9 extra routines (27/27 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-sh2-z3-"));
  try {
    for (const name of SH2_BUNDLES) {
      const dir = join(ROOT, `catalog/sh/${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync(
            "node",
            ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--timeout-ms", "60000", "--json"],
            { cwd: ROOT, encoding: "utf8" },
          ),
        ) as { verdict: string };
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const wArgs = [
        "src/cli.ts",
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wasmPath,
        "--func",
        name,
        "--spec",
        join(dir, "wasm32", "spec.json"),
        "--solver",
        "z3",
        "--timeout-ms",
        "60000",
        "--json",
      ];
      const wHints = join(dir, "wasm32", "proof.json");
      if (existsSync(wHints)) wArgs.push("--hints", wHints);
      const outW = JSON.parse(execFileSync("node", wArgs, { cwd: ROOT, encoding: "utf8" })) as { verdict: string };
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
