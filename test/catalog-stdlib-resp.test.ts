import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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

const RESP_BUNDLES: readonly string[] = [
  "catalog/resp/bulk_len_parse@0.0.0",
  "catalog/resp/crlf_off@0.0.0",
  "catalog/resp/is_aggregate@0.0.0",
  "catalog/resp/is_null_array@0.0.0",
  "catalog/resp/is_null_bulk@0.0.0",
  "catalog/resp/type_of@0.0.0",
  "catalog/resp/is_resp2_prefix@0.0.0",
  "catalog/resp/is_resp3_only_prefix@0.0.0",
  "catalog/resp/is_error_prefix@0.0.0",
  "catalog/resp/is_ok_reply@0.0.0",
  "catalog/resp/is_pong_reply@0.0.0",
  "catalog/resp/is_resp3_null@0.0.0",
  "catalog/resp/bool_parse@0.0.0",
  "catalog/resp/is_empty_bulk@0.0.0",
  "catalog/resp/is_empty_array@0.0.0",
  "catalog/resp/array_len_parse@0.0.0",
  "catalog/resp/simple_str_len@0.0.0",
  "catalog/resp/int_parse_u32@0.0.0",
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

function loadCode(relBundle: string, arch: ArchKind): Uint8Array {
  const subdir = arch === "x64" ? "x86_64" : arch;
  const relHex = `${relBundle}/${subdir}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
}

function callInt(arch: ArchKind, relBundle: string, exportName: string, arg: number): number {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const res = callExport(inst.instance, exportName, [i32Val(arg | 0)]);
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
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function callBuf(arch: ArchKind, relBundle: string, exportName: string, text: string): number {
  const buf = new TextEncoder().encode(text);
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(buf, 16);
    const res = callExport(inst.instance, exportName, [i32Val(16), i32Val(buf.length)]);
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
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

test("Area 33 resp catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(RESP_BUNDLES.length, 18);
  for (const rel of RESP_BUNDLES) {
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

test("Area 33 resp RESP2 & RESP3 wire-protocol cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "catalog/resp/type_of@0.0.0", "type_of", 0x2b), 1);
    assert.equal(callInt(arch, "catalog/resp/type_of@0.0.0", "type_of", 0x7e), 10);
    assert.equal(callInt(arch, "catalog/resp/is_aggregate@0.0.0", "is_aggregate", 0x25), 1);
    assert.equal(callInt(arch, "catalog/resp/is_resp2_prefix@0.0.0", "is_resp2_prefix", 0x24), 1);
    assert.equal(callInt(arch, "catalog/resp/is_resp3_only_prefix@0.0.0", "is_resp3_only_prefix", 0x7c), 1);
    assert.equal(callInt(arch, "catalog/resp/is_error_prefix@0.0.0", "is_error_prefix", 0x21), 1);

    assert.equal(callBuf(arch, "catalog/resp/crlf_off@0.0.0", "crlf_off", "+OK\r\n"), 3);
    assert.equal(callBuf(arch, "catalog/resp/is_ok_reply@0.0.0", "is_ok_reply", "+OK\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/is_pong_reply@0.0.0", "is_pong_reply", "+PONG\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/is_resp3_null@0.0.0", "is_resp3_null", "_\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/is_null_bulk@0.0.0", "is_null_bulk", "$-1\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/is_null_array@0.0.0", "is_null_array", "*-1\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/is_empty_bulk@0.0.0", "is_empty_bulk", "$0\r\n\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/is_empty_array@0.0.0", "is_empty_array", "*0\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/bool_parse@0.0.0", "bool_parse", "#t\r\n"), 1);
    assert.equal(callBuf(arch, "catalog/resp/bool_parse@0.0.0", "bool_parse", "#f\r\n"), 0);
    assert.equal(callBuf(arch, "catalog/resp/bulk_len_parse@0.0.0", "bulk_len_parse", "$5\r\nhello\r\n"), 5);
    assert.equal(callBuf(arch, "catalog/resp/array_len_parse@0.0.0", "array_len_parse", "*3\r\n$3\r\nSET\r\n"), 3);
    assert.equal(callBuf(arch, "catalog/resp/simple_str_len@0.0.0", "simple_str_len", "+PONG\r\n"), 4);
    assert.equal(callBuf(arch, "catalog/resp/simple_str_len@0.0.0", "simple_str_len", "+a\nb\r\n"), -1);
    assert.equal(callBuf(arch, "catalog/resp/int_parse_u32@0.0.0", "int_parse_u32", ":1000\r\n"), 1000);
  }
});
