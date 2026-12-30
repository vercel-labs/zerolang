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
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const H2_BUNDLES: readonly string[] = [
  "catalog/h2/frame_len_u24@0.0.0",
  "catalog/h2/frame_type_valid@0.0.0",
  "catalog/h2/is_ack_flag@0.0.0",
  "catalog/h2/is_preface_prefix@0.0.0",
  "catalog/h2/setting_id_valid@0.0.0",
  "catalog/h2/stream_id_u31@0.0.0",
  "catalog/h2/error_code_valid@0.0.0",
  "catalog/h2/max_frame_size_valid@0.0.0",
  "catalog/h2/stream_id_is_client@0.0.0",
  "catalog/h2/stream_id_is_server@0.0.0",
  "catalog/h2/hpack_prefix_kind@0.0.0",
  "catalog/h2/frame_type_of@0.0.0",
  "catalog/h2/frame_flags_of@0.0.0",
  "catalog/h2/is_end_stream@0.0.0",
  "catalog/h2/is_end_headers@0.0.0",
  "catalog/h2/is_padded@0.0.0",
  "catalog/h2/window_update_inc@0.0.0",
  "catalog/h2/goaway_error_code@0.0.0",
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
    const wArgs: WasmValue[] = [i32Val(16), i32Val(buf.length)];
    const res = callExport(inst.instance, exportName, wArgs);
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

test("Area 11 h2 catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(H2_BUNDLES.length, 18);
  for (const rel of H2_BUNDLES) {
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

test("Area 11 h2 RFC 9113 framing, settings, flow-control, GOAWAY, and HPACK cross-arch execution parity", () => {
  const arches = activeArches();
  const preface = "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a";
  const hdrHeaders = "004000010d80000003"; // len=16384, type=HEADERS(1), flags=0x0d (END_STREAM|END_HEADERS|PADDED), sid=3 (R-bit set)
  const winUpd = "8000ffff";
  const goaway = "000000070000000b";

  for (const arch of arches) {
    assert.equal(callBuf(arch, "catalog/h2/is_preface_prefix@0.0.0", "is_preface_prefix", preface), 1n);
    assert.equal(callBuf(arch, "catalog/h2/frame_len_u24@0.0.0", "frame_len_u24", hdrHeaders), 16384n);
    assert.equal(callBuf(arch, "catalog/h2/stream_id_u31@0.0.0", "stream_id_u31", hdrHeaders), 3n);
    assert.equal(callBuf(arch, "catalog/h2/frame_type_of@0.0.0", "frame_type_of", hdrHeaders), 1n);
    assert.equal(callBuf(arch, "catalog/h2/frame_flags_of@0.0.0", "frame_flags_of", hdrHeaders), 13n);
    assert.equal(callBuf(arch, "catalog/h2/is_end_stream@0.0.0", "is_end_stream", hdrHeaders), 1n);
    assert.equal(callBuf(arch, "catalog/h2/is_end_headers@0.0.0", "is_end_headers", hdrHeaders), 1n);
    assert.equal(callBuf(arch, "catalog/h2/is_padded@0.0.0", "is_padded", hdrHeaders), 1n);
    assert.equal(callBuf(arch, "catalog/h2/window_update_inc@0.0.0", "window_update_inc", winUpd), 65535n);
    assert.equal(callBuf(arch, "catalog/h2/goaway_error_code@0.0.0", "goaway_error_code", goaway, "i64"), 11n);

    assert.equal(callInt(arch, "catalog/h2/frame_type_valid@0.0.0", "frame_type_valid", 9), 1);
    assert.equal(callInt(arch, "catalog/h2/is_ack_flag@0.0.0", "is_ack_flag", 5), 1);
    assert.equal(callInt(arch, "catalog/h2/setting_id_valid@0.0.0", "setting_id_valid", 6), 1);
    assert.equal(callInt(arch, "catalog/h2/error_code_valid@0.0.0", "error_code_valid", 13), 1);
    assert.equal(callInt(arch, "catalog/h2/max_frame_size_valid@0.0.0", "max_frame_size_valid", 16384), 1);
    assert.equal(callInt(arch, "catalog/h2/stream_id_is_client@0.0.0", "stream_id_is_client", 3), 1);
    assert.equal(callInt(arch, "catalog/h2/stream_id_is_server@0.0.0", "stream_id_is_server", 4), 1);
    assert.equal(callInt(arch, "catalog/h2/hpack_prefix_kind@0.0.0", "hpack_prefix_kind", 0x82), 1);
    assert.equal(callInt(arch, "catalog/h2/hpack_prefix_kind@0.0.0", "hpack_prefix_kind", 0x40), 2);
    assert.equal(callInt(arch, "catalog/h2/hpack_prefix_kind@0.0.0", "hpack_prefix_kind", 0x20), 3);
    assert.equal(callInt(arch, "catalog/h2/hpack_prefix_kind@0.0.0", "hpack_prefix_kind", 0x10), 4);
    assert.equal(callInt(arch, "catalog/h2/hpack_prefix_kind@0.0.0", "hpack_prefix_kind", 0x0f), 0);
  }
});
