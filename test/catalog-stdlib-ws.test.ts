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
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const WS_BUNDLES: readonly string[] = [
  "catalog/ws/close_code_valid@0.0.0",
  "catalog/ws/header_len@0.0.0",
  "catalog/ws/is_control_opcode@0.0.0",
  "catalog/ws/is_fin@0.0.0",
  "catalog/ws/is_valid_opcode@0.0.0",
  "catalog/ws/opcode@0.0.0",
  "catalog/ws/rsv_bits@0.0.0",
  "catalog/ws/is_rsv1@0.0.0",
  "catalog/ws/is_masked@0.0.0",
  "catalog/ws/payload_len7@0.0.0",
  "catalog/ws/is_data_opcode@0.0.0",
  "catalog/ws/close_code_class@0.0.0",
  "catalog/ws/payload_len_u64@0.0.0",
  "catalog/ws/frame_hdr_valid@0.0.0",
  "catalog/ws/is_client_frame@0.0.0",
  "catalog/ws/is_server_frame@0.0.0",
  "catalog/ws/close_payload_code@0.0.0",
  "catalog/ws/frame_is_complete@0.0.0",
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

function callBuf(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  bufHex: string,
  wasmRet: "i32" | "i64" = "i32",
): bigint {
  const buf = Uint8Array.from(Buffer.from(bufHex, "hex"));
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
    if (wasmRet === "i64") {
      assert.equal(retVal.tag, VAL_I64);
      return BigInt.asIntN(64, (BigInt(retVal.b >>> 0) << 32n) | BigInt(retVal.a >>> 0));
    }
    assert.equal(retVal.tag, VAL_I32);
    return BigInt(retVal.a | 0);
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
  return BigInt.asIntN(64, BigInt(reply.run.result));
}

test("Area 11 ws catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(WS_BUNDLES.length, 18);
  for (const rel of WS_BUNDLES) {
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

test("Area 11 ws RFC 6455 WebSocket framing & close code cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "catalog/ws/is_fin@0.0.0", "is_fin", 0x81), 1);
    assert.equal(callInt(arch, "catalog/ws/opcode@0.0.0", "opcode", 0x8a), 10);
    assert.equal(callInt(arch, "catalog/ws/is_control_opcode@0.0.0", "is_control_opcode", 8), 1);
    assert.equal(callInt(arch, "catalog/ws/is_valid_opcode@0.0.0", "is_valid_opcode", 9), 1);
    assert.equal(callInt(arch, "catalog/ws/is_data_opcode@0.0.0", "is_data_opcode", 2), 1);
    assert.equal(callInt(arch, "catalog/ws/rsv_bits@0.0.0", "rsv_bits", 0xc1), 4);
    assert.equal(callInt(arch, "catalog/ws/is_rsv1@0.0.0", "is_rsv1", 0xc1), 1);
    assert.equal(callInt(arch, "catalog/ws/is_masked@0.0.0", "is_masked", 0x85), 1);
    assert.equal(callInt(arch, "catalog/ws/payload_len7@0.0.0", "payload_len7", 0xfe), 126);
    assert.equal(callInt(arch, "catalog/ws/close_code_valid@0.0.0", "close_code_valid", 1000), 1);
    assert.equal(callInt(arch, "catalog/ws/close_code_class@0.0.0", "close_code_class", 4001), 4);

    assert.equal(callBuf(arch, "catalog/ws/header_len@0.0.0", "header_len", "82fe010001020304"), 8n);
    assert.equal(callBuf(arch, "catalog/ws/payload_len_u64@0.0.0", "payload_len_u64", "827f00000000000186a0", "i64"), 100000n);
    assert.equal(callBuf(arch, "catalog/ws/frame_hdr_valid@0.0.0", "frame_hdr_valid", "818501020304"), 1n);
    assert.equal(callBuf(arch, "catalog/ws/is_client_frame@0.0.0", "is_client_frame", "818501020304"), 1n);
    assert.equal(callBuf(arch, "catalog/ws/is_server_frame@0.0.0", "is_server_frame", "8105"), 1n);
    assert.equal(callBuf(arch, "catalog/ws/close_payload_code@0.0.0", "close_payload_code", "03e8627965"), 1000n);
    assert.equal(callBuf(arch, "catalog/ws/frame_is_complete@0.0.0", "frame_is_complete", "818201020304aabb"), 1n);
    assert.equal(callBuf(arch, "catalog/ws/frame_is_complete@0.0.0", "frame_is_complete", "827e007f" + "aa".repeat(127)), 1n);
    assert.equal(callBuf(arch, "catalog/ws/frame_is_complete@0.0.0", "frame_is_complete", "827e007f" + "aa".repeat(126)), 0n);
  }
});
