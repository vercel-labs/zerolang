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

const GRPC_BUNDLES: readonly string[] = [
  "catalog/grpc/frame_msg_len@0.0.0",
  "catalog/grpc/frame_total_len@0.0.0",
  "catalog/grpc/is_compressed_flag@0.0.0",
  "catalog/grpc/status_retryable@0.0.0",
  "catalog/grpc/status_to_http@0.0.0",
  "catalog/grpc/status_valid@0.0.0",
  "catalog/grpc/http_to_status@0.0.0",
  "catalog/grpc/status_is_client_err@0.0.0",
  "catalog/grpc/status_is_server_err@0.0.0",
  "catalog/grpc/timeout_unit_kind@0.0.0",
  "catalog/grpc/is_web_trailer_flag@0.0.0",
  "catalog/grpc/is_bin_header_name@0.0.0",
  "catalog/grpc/frame_is_complete@0.0.0",
  "catalog/grpc/is_grpc_content_type@0.0.0",
  "catalog/grpc/status_parse_ascii@0.0.0",
  "catalog/grpc/encoding_kind@0.0.0",
  "catalog/grpc/timeout_parse_val@0.0.0",
  "catalog/grpc/method_path_valid@0.0.0",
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

function callBuf(arch: ArchKind, relBundle: string, exportName: string, bufHex: string): number {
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

test("Area 11 grpc catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(GRPC_BUNDLES.length, 18);
  for (const rel of GRPC_BUNDLES) {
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

test("Area 11 grpc framing, status & header cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "catalog/grpc/is_compressed_flag@0.0.0", "is_compressed_flag", 1), 1);
    assert.equal(callInt(arch, "catalog/grpc/is_web_trailer_flag@0.0.0", "is_web_trailer_flag", 0x80), 1);
    assert.equal(callInt(arch, "catalog/grpc/status_valid@0.0.0", "status_valid", 16), 1);
    assert.equal(callInt(arch, "catalog/grpc/status_retryable@0.0.0", "status_retryable", 14), 1);
    assert.equal(callInt(arch, "catalog/grpc/status_to_http@0.0.0", "status_to_http", 14), 503);
    assert.equal(callInt(arch, "catalog/grpc/http_to_status@0.0.0", "http_to_status", 503), 14);
    assert.equal(callInt(arch, "catalog/grpc/status_is_client_err@0.0.0", "status_is_client_err", 5), 1);
    assert.equal(callInt(arch, "catalog/grpc/status_is_server_err@0.0.0", "status_is_server_err", 13), 1);
    assert.equal(callInt(arch, "catalog/grpc/timeout_unit_kind@0.0.0", "timeout_unit_kind", 0x6d), 4);

    assert.equal(callBuf(arch, "catalog/grpc/frame_msg_len@0.0.0", "frame_msg_len", "0100000100"), 256);
    assert.equal(callBuf(arch, "catalog/grpc/frame_total_len@0.0.0", "frame_total_len", "0100000100"), 261);
    assert.equal(callBuf(arch, "catalog/grpc/frame_is_complete@0.0.0", "frame_is_complete", "0100000003aabbcc"), 1);
    assert.equal(callBuf(arch, "catalog/grpc/is_bin_header_name@0.0.0", "is_bin_header_name", "677270632d74726163652d62696e"), 1);
    assert.equal(callBuf(arch, "catalog/grpc/is_grpc_content_type@0.0.0", "is_grpc_content_type", "6170706c69636174696f6e2f677270632b70726f746f"), 1);
    assert.equal(callBuf(arch, "catalog/grpc/status_parse_ascii@0.0.0", "status_parse_ascii", "3134"), 14);
    assert.equal(callBuf(arch, "catalog/grpc/encoding_kind@0.0.0", "encoding_kind", "6465666c617465"), 3);
    assert.equal(callBuf(arch, "catalog/grpc/timeout_parse_val@0.0.0", "timeout_parse_val", "3530306d"), 500);
    assert.equal(callBuf(arch, "catalog/grpc/method_path_valid@0.0.0", "method_path_valid", "2f706b672e477265657465722f53617948656c6c6f"), 1);
  }
});
