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
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const LOG_BUNDLES: readonly string[] = [
  "catalog/log/syslog_pri_encode@0.0.0",
  "catalog/log/syslog_pri_facility@0.0.0",
  "catalog/log/syslog_pri_severity@0.0.0",
  "catalog/log/syslog_pri_parse@0.0.0",
  "catalog/log/logfmt_key_valid@0.0.0",
  "catalog/log/logfmt_next_pair_off@0.0.0",
  "catalog/log/level_filter@0.0.0",
  "catalog/log/level_parse@0.0.0",
  "catalog/log/sample_trace_u64@0.0.0",
  "catalog/log/logfmt_val_needs_quote@0.0.0",
  "catalog/log/prom_metric_name_valid@0.0.0",
  "catalog/log/traceparent_flags@0.0.0",
  "catalog/log/traceparent_valid@0.0.0",
  "catalog/log/hdr_bucket_idx@0.0.0",
  "catalog/log/token_bucket_step@0.0.0",
  "catalog/log/secret_key_match@0.0.0",
  "catalog/log/secret_mask_span@0.0.0",
  "catalog/log/kv_pair_write@0.0.0",
];

type ArchKind = "x64" | "arm64" | "wasm32";
type CallArg =
  | { kind: "buf"; index: number }
  | { kind: "int"; value: number | bigint; wasmType?: "i32" | "i64" };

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

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[], baseOffset = 0): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = baseOffset;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(Math.max(total, 64));
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function callRoutine(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  buffers: readonly Uint8Array[],
  args: readonly CallArg[],
  wasmRetType: "i32" | "i64" = "i32",
): { result: number | bigint; buffers: Uint8Array[] } {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const { image, offsets } = packBuffers(buffers, 16);
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true, `wasm decode failed for ${relBundle}`);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true, `wasm instantiate failed for ${relBundle}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wArgs: WasmValue[] = args.map((a) => {
      if (a.kind === "buf") return i32Val(offsets[a.index]!);
      if (a.wasmType === "i64") {
        const v = BigInt.asUintN(64, BigInt(a.value));
        return i64Val(Number(v & 0xffffffffn) | 0, Number((v >> 32n) & 0xffffffffn) | 0);
      }
      return i32Val(Number(a.value));
    });
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${relBundle}: ${res.status}`);
    const retVal = res.values[0]!;
    const outBufs = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    if (wasmRetType === "i64") {
      assert.equal(retVal.tag, VAL_I64);
      const u = (BigInt(retVal.b >>> 0) << 32n) | BigInt(retVal.a >>> 0);
      return { result: BigInt.asIntN(64, u), buffers: outBufs };
    }
    assert.equal(retVal.tag, VAL_I32);
    return { result: retVal.a | 0, buffers: outBufs };
  }

  const { image, offsets } = packBuffers(buffers, 0);
  const regNames =
    arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] = a.kind === "buf" ? `input+0x${offsets[a.index]!.toString(16)}` : u64Hex(a.value);
  }
  const reply = runGuest({
    code,
    stdin: image,
    limits: GUEST_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${relBundle} outcome=${reply.run.outcome}`);
  const raw = BigInt.asIntN(64, BigInt(reply.run.result));
  const after = reply.inputAfter ?? image;
  const outBufs = buffers.map((b, i) => after.slice(offsets[i]!, offsets[i]! + b.length));
  return { result: wasmRetType === "i64" ? raw : Number(raw), buffers: outBufs };
}

function enc(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function dec(u: Uint8Array): string {
  return new TextDecoder().decode(u);
}

test("Area 31 log catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(LOG_BUNDLES.length, 18);
  for (const rel of LOG_BUNDLES) {
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `validateBundleDir failed for ${rel}: ${v.message}`);
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
      schema: string;
      version: string;
      arches: Record<string, unknown>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    assert.equal(m.version, "0.0.0");
    assert.ok(m.arches.x86_64 && m.arches.arm64 && m.arches.wasm32, `missing arch in ${rel}`);
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("Area 31 log syslog + logfmt + level + traceparent + HDR + token_bucket + redaction cross-arch parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    // Syslog roundtrip
    const pri = callRoutine(arch, "catalog/log/syslog_pri_encode@0.0.0", "syslog_pri_encode", [], [
      { kind: "int", value: 20n, wasmType: "i64" },
      { kind: "int", value: 5n, wasmType: "i64" },
    ], "i64");
    assert.equal(pri.result, 165n);
    const fac = callRoutine(arch, "catalog/log/syslog_pri_facility@0.0.0", "syslog_pri_facility", [], [
      { kind: "int", value: 165n, wasmType: "i64" },
    ], "i64");
    assert.equal(fac.result, 20n);
    const sev = callRoutine(arch, "catalog/log/syslog_pri_severity@0.0.0", "syslog_pri_severity", [], [
      { kind: "int", value: 165n, wasmType: "i64" },
    ], "i64");
    assert.equal(sev.result, 5n);

    // Level parse + filter
    const lvl = callRoutine(arch, "catalog/log/level_parse@0.0.0", "level_parse", [enc("WaRnInG")], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 7 },
    ]);
    assert.equal(lvl.result, 30);
    const allowed = callRoutine(arch, "catalog/log/level_filter@0.0.0", "level_filter", [], [
      { kind: "int", value: 30n, wasmType: "i64" },
      { kind: "int", value: 20n, wasmType: "i64" },
    ], "i64");
    assert.equal(allowed.result, 1n);

    // Sample trace deterministic parity
    const s1 = callRoutine(arch, "catalog/log/sample_trace_u64@0.0.0", "sample_trace_u64", [], [
      { kind: "int", value: 1n, wasmType: "i64" },
      { kind: "int", value: 6238072747940578790n, wasmType: "i64" },
    ], "i64");
    assert.equal(s1.result, 1n);
    const s0 = callRoutine(arch, "catalog/log/sample_trace_u64@0.0.0", "sample_trace_u64", [], [
      { kind: "int", value: 1n, wasmType: "i64" },
      { kind: "int", value: 6238072747940578789n, wasmType: "i64" },
    ], "i64");
    assert.equal(s0.result, 0n);

    // W3C traceparent valid + flags
    const tp = enc("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    const tpValid = callRoutine(arch, "catalog/log/traceparent_valid@0.0.0", "traceparent_valid", [tp], [
      { kind: "buf", index: 0 },
      { kind: "int", value: tp.length },
    ]);
    assert.equal(tpValid.result, 1);
    const tpFlags = callRoutine(arch, "catalog/log/traceparent_flags@0.0.0", "traceparent_flags", [tp], [
      { kind: "buf", index: 0 },
      { kind: "int", value: tp.length },
    ]);
    assert.equal(tpFlags.result, 1);

    // Prometheus metric name
    const pm = enc("http_request_duration_seconds_bucket");
    const pmOk = callRoutine(arch, "catalog/log/prom_metric_name_valid@0.0.0", "prom_metric_name_valid", [pm], [
      { kind: "buf", index: 0 },
      { kind: "int", value: pm.length },
    ]);
    assert.equal(pmOk.result, 1);

    // HDR histogram bucket index
    const hb = callRoutine(arch, "catalog/log/hdr_bucket_idx@0.0.0", "hdr_bucket_idx", [], [
      { kind: "int", value: 31n, wasmType: "i64" },
      { kind: "int", value: 3n, wasmType: "i64" },
    ], "i64");
    assert.equal(hb.result, 23n);

    // Token bucket rate limiter step
    const tb = callRoutine(arch, "catalog/log/token_bucket_step@0.0.0", "token_bucket_step", [], [
      { kind: "int", value: 90n, wasmType: "i64" },
      { kind: "int", value: 100n, wasmType: "i64" },
      { kind: "int", value: 50n, wasmType: "i64" },
      { kind: "int", value: 30n, wasmType: "i64" },
    ], "i64");
    assert.equal(tb.result, 70n);

    // Secret key match + mask span
    const sk = enc("X-Api-Token");
    const isSec = callRoutine(arch, "catalog/log/secret_key_match@0.0.0", "secret_key_match", [sk], [
      { kind: "buf", index: 0 },
      { kind: "int", value: sk.length },
    ]);
    assert.equal(isSec.result, 1);
    const rawSecret = enc("sk_live_9876");
    const masked = callRoutine(arch, "catalog/log/secret_mask_span@0.0.0", "secret_mask_span", [rawSecret, new Uint8Array(12)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: rawSecret.length },
      { kind: "int", value: 4 },
      { kind: "buf", index: 1 },
      { kind: "int", value: 12 },
    ]);
    assert.equal(masked.result, 12);
    assert.equal(dec(masked.buffers[1]!), "********9876");

    // logfmt kv_pair_write + logfmt_next_pair_off roundtrip
    const kvOut = new Uint8Array(32);
    const k = enc("msg");
    const v = enc('hi "world"\nok');
    const written = callRoutine(arch, "catalog/log/kv_pair_write@0.0.0", "kv_pair_write", [k, v, kvOut], [
      { kind: "buf", index: 0 },
      { kind: "int", value: k.length },
      { kind: "buf", index: 1 },
      { kind: "int", value: v.length },
      { kind: "buf", index: 2 },
      { kind: "int", value: kvOut.length },
    ]);
    assert.equal(written.result, 22);
    const formatted = written.buffers[2]!.slice(0, 22);
    assert.equal(dec(formatted), 'msg="hi \\"world\\"\\nok"');
    const nextOff = callRoutine(arch, "catalog/log/logfmt_next_pair_off@0.0.0", "logfmt_next_pair_off", [formatted], [
      { kind: "buf", index: 0 },
      { kind: "int", value: formatted.length },
    ]);
    assert.equal(nextOff.result, 22);
  }
});
