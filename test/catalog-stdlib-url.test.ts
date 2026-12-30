import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const STDLIB_URL_BUNDLES: readonly string[] = [
  "catalog/url/authority_end@0.0.0",
  "catalog/url/has_authority_prefix@0.0.0",
  "catalog/url/host_is_ipv6_literal@0.0.0",
  "catalog/url/is_host_forbidden@0.0.0",
  "catalog/url/is_pchar@0.0.0",
  "catalog/url/is_scheme_char@0.0.0",
  "catalog/url/parse_rfc3986@0.0.0",
  "catalog/url/percent_encode@0.0.0",
  "catalog/url/percent_encoded_len@0.0.0",
  "catalog/url/query_count_pairs@0.0.0",
  "catalog/url/query_encode@0.0.0",
  "catalog/url/scheme_is_special@0.0.0",
];

type ArchKind = "x86_64" | "arm64" | "wasm32";
type CallArg = { kind: "buf"; index: number } | { kind: "int"; value: number };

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
  return cachedX64Available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];
}

function loadCode(relBundle: string, arch: ArchKind): Uint8Array {
  const relHex = `${relBundle}/${arch}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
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
): { result: number; buffers: Uint8Array[] } {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const { image, offsets } = packBuffers(buffers, 16);
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true, `wasm decode failed for ${relBundle}`);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true, `wasm instantiate failed for ${relBundle}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wArgs: WasmValue[] = args.map((a) =>
      a.kind === "buf" ? i32Val(offsets[a.index]!) : i32Val(a.value),
    );
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${relBundle}: ${res.status}`);
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    const outBufs = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    return { result: retVal.a | 0, buffers: outBufs };
  }

  const { image, offsets } = packBuffers(buffers, 0);
  const regNames = arch === "arm64" ? ["x0", "x1", "x2", "x3"] : ["rdi", "rsi", "rdx", "rcx"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] =
      a.kind === "buf"
        ? `input+0x${offsets[a.index]!.toString(16)}`
        : "0x" + BigInt.asUintN(64, BigInt(a.value)).toString(16);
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
  assert.equal(reply.error, "", `${relBundle}/${arch} guest error: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${relBundle}/${arch} outcome: ${reply.run.outcome}`);
  const retI32 = Number(BigInt.asIntN(64, BigInt(reply.run.result)));
  const memOut = reply.inputAfter ?? image;
  const outBufs = buffers.map((b, i) => memOut.slice(offsets[i]!, offsets[i]! + b.length));
  return { result: retI32, buffers: outBufs };
}

function ascii(s: string): Uint8Array {
  return Uint8Array.from(Buffer.from(s, "utf8"));
}

function decodeU32s(buf: Uint8Array): number[] {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const out: number[] = [];
  for (let i = 0; i + 4 <= buf.length; i += 4) {
    out.push(view.getUint32(i, true));
  }
  return out;
}

test("all 12 stdlib url bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const arches: readonly ArchKind[] = ["x86_64", "arm64", "wasm32"];
  for (const rel of STDLIB_URL_BUNDLES) {
    for (const arch of arches) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("percent_encode, percent_encoded_len, and query_encode match across all active architectures", () => {
  const arches = activeArches();
  const sample = "a b+c/d?e=f&g~._-";
  const srcBytes = ascii(sample);
  const bufLen = 64;
  const paddedSrc = new Uint8Array(bufLen);
  paddedSrc.set(srcBytes, 0);

  for (const arch of arches) {
    const encLenRes = callRoutine(arch, "catalog/url/percent_encoded_len@0.0.0", "percent_encoded_len", [srcBytes], [
      { kind: "buf", index: 0 },
      { kind: "int", value: srcBytes.length },
    ]);
    assert.equal(encLenRes.result, 29, `${arch}: percent_encoded_len mismatch`);

    const encRes = callRoutine(arch, "catalog/url/percent_encode@0.0.0", "percent_encode", [new Uint8Array(bufLen), paddedSrc], [
      { kind: "buf", index: 0 },
      { kind: "buf", index: 1 },
      { kind: "int", value: bufLen },
      { kind: "int", value: srcBytes.length },
    ]);
    assert.equal(encRes.result, 29, `${arch}: percent_encode len mismatch`);
    const encStr = Buffer.from(encRes.buffers[0]!.slice(0, encRes.result)).toString("utf8");
    assert.equal(encStr, "a%20b%2Bc%2Fd%3Fe%3Df%26g~._-", `${arch}: percent_encode output mismatch`);

    const qRes = callRoutine(arch, "catalog/url/query_encode@0.0.0", "query_encode", [new Uint8Array(bufLen), paddedSrc], [
      { kind: "buf", index: 0 },
      { kind: "buf", index: 1 },
      { kind: "int", value: bufLen },
      { kind: "int", value: srcBytes.length },
    ]);
    assert.equal(qRes.result, 27, `${arch}: query_encode len mismatch`);
    const qStr = Buffer.from(qRes.buffers[0]!.slice(0, qRes.result)).toString("utf8");
    assert.equal(qStr, "a+b%2Bc%2Fd%3Fe%3Df%26g~._-", `${arch}: query_encode output mismatch`);
  }
});

test("parse_rfc3986, scheme_is_special, authority_end, and host_is_ipv6_literal agree across all active architectures", () => {
  const arches = activeArches();
  const uri = "HTTPS://[::1]:8443/v1/items?a=1&b=2#done";
  const uriBytes = ascii(uri);

  for (const arch of arches) {
    const parsed = callRoutine(arch, "catalog/url/parse_rfc3986@0.0.0", "parse_rfc3986", [uriBytes, new Uint8Array(40)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: uriBytes.length },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(parsed.result, 15, `${arch}: parse_rfc3986 mask`);
    const spans = decodeU32s(parsed.buffers[1]!);
    const slice = (idx: number) => uri.slice(spans[idx]!, spans[idx]! + spans[idx + 1]!);
    assert.equal(slice(0), "HTTPS", `${arch}: scheme`);
    assert.equal(slice(2), "[::1]:8443", `${arch}: authority`);
    assert.equal(slice(4), "/v1/items", `${arch}: path`);
    assert.equal(slice(6), "a=1&b=2", `${arch}: query`);
    assert.equal(slice(8), "done", `${arch}: fragment`);

    const schemeKind = callRoutine(arch, "catalog/url/scheme_is_special@0.0.0", "scheme_is_special", [ascii(slice(0))], [
      { kind: "buf", index: 0 },
      { kind: "int", value: slice(0).length },
    ]);
    assert.equal(schemeKind.result, 2, `${arch}: HTTPS special scheme kind`);

    const ipv6Ok = callRoutine(arch, "catalog/url/host_is_ipv6_literal@0.0.0", "host_is_ipv6_literal", [ascii("[::1]")], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 5 },
    ]);
    assert.equal(ipv6Ok.result, 1, `${arch}: [::1] valid ipv6`);

    const pairs = callRoutine(arch, "catalog/url/query_count_pairs@0.0.0", "query_count_pairs", [ascii(slice(6))], [
      { kind: "buf", index: 0 },
      { kind: "int", value: slice(6).length },
    ]);
    assert.equal(pairs.result, 2, `${arch}: query pair count`);
  }
});
