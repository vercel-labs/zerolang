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

const QUIC_BUNDLES: readonly string[] = [
  "catalog/quic/is_long_hdr@0.0.0",
  "catalog/quic/is_short_hdr@0.0.0",
  "catalog/quic/long_pkt_type@0.0.0",
  "catalog/quic/stun_has_cookie@0.0.0",
  "catalog/quic/version_kind@0.0.0",
  "catalog/quic/wg_msg_type_valid@0.0.0",
  "catalog/quic/varint_len@0.0.0",
  "catalog/quic/pkt_num_len@0.0.0",
  "catalog/quic/spin_bit@0.0.0",
  "catalog/quic/key_phase_bit@0.0.0",
  "catalog/quic/stream_id_kind@0.0.0",
  "catalog/quic/frame_kind@0.0.0",
  "catalog/quic/varint_decode_u64@0.0.0",
  "catalog/quic/dcid_len@0.0.0",
  "catalog/quic/scid_len@0.0.0",
  "catalog/quic/long_hdr_cid_end@0.0.0",
  "catalog/quic/is_initial_v1@0.0.0",
  "catalog/quic/is_retry_v1@0.0.0",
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

test("Area 11 quic catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(QUIC_BUNDLES.length, 18);
  for (const rel of QUIC_BUNDLES) {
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

test("Area 11 quic RFC 9000 framing, varint & CID cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "catalog/quic/is_long_hdr@0.0.0", "is_long_hdr", 0xc0), 1);
    assert.equal(callInt(arch, "catalog/quic/is_short_hdr@0.0.0", "is_short_hdr", 0x40), 1);
    assert.equal(callInt(arch, "catalog/quic/long_pkt_type@0.0.0", "long_pkt_type", 0xe0), 2);
    assert.equal(callInt(arch, "catalog/quic/varint_len@0.0.0", "varint_len", 0xc2), 8);
    assert.equal(callInt(arch, "catalog/quic/pkt_num_len@0.0.0", "pkt_num_len", 0xc3), 4);
    assert.equal(callInt(arch, "catalog/quic/spin_bit@0.0.0", "spin_bit", 0x60), 1);
    assert.equal(callInt(arch, "catalog/quic/key_phase_bit@0.0.0", "key_phase_bit", 0x44), 1);
    assert.equal(callInt(arch, "catalog/quic/stream_id_kind@0.0.0", "stream_id_kind", 7), 3);
    assert.equal(callInt(arch, "catalog/quic/frame_kind@0.0.0", "frame_kind", 14), 7);

    assert.equal(callBuf(arch, "catalog/quic/stun_has_cookie@0.0.0", "stun_has_cookie", "000100002112a4420102030405060708090a0b0c"), 1n);
    assert.equal(callBuf(arch, "catalog/quic/version_kind@0.0.0", "version_kind", "c06b3343cf08"), 3n);
    assert.equal(callBuf(arch, "catalog/quic/wg_msg_type_valid@0.0.0", "wg_msg_type_valid", "04000000" + "00".repeat(28)), 1n);
    assert.equal(callBuf(arch, "catalog/quic/varint_decode_u64@0.0.0", "varint_decode_u64", "c2197c5eff14e88c", "i64"), 151288809941952652n);
    assert.equal(callBuf(arch, "catalog/quic/varint_decode_u64@0.0.0", "varint_decode_u64", "9d7f3e", "i64"), 0n);
    assert.equal(callBuf(arch, "catalog/quic/dcid_len@0.0.0", "dcid_len", "c00000000104aabbccdd02eeff"), 4n);
    assert.equal(callBuf(arch, "catalog/quic/scid_len@0.0.0", "scid_len", "c00000000104aabbccdd02eeff"), 2n);
    assert.equal(callBuf(arch, "catalog/quic/long_hdr_cid_end@0.0.0", "long_hdr_cid_end", "c00000000104aabbccdd02eeff"), 13n);
    assert.equal(callBuf(arch, "catalog/quic/is_initial_v1@0.0.0", "is_initial_v1", "c30000000104aabbccdd02eeff"), 1n);
    assert.equal(callBuf(arch, "catalog/quic/is_retry_v1@0.0.0", "is_retry_v1", "f00000000100000102030405060708090a0b0c0d0e0f10"), 1n);
  }
});
