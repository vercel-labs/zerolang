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

const ROOT = resolve(import.meta.dirname, "..");

const STDLIB_JWT_BUNDLES: readonly string[] = [
  "catalog/jwt/b64url_decode@0.0.0",
  "catalog/jwt/b64url_encode@0.0.0",
  "catalog/jwt/b64url_valid@0.0.0",
  "catalog/jwt/bearer_strip_off@0.0.0",
  "catalog/jwt/compact_valid@0.0.0",
  "catalog/jwt/decoded_len@0.0.0",
  "catalog/jwt/dot1_off@0.0.0",
  "catalog/jwt/dot2_off@0.0.0",
  "catalog/jwt/encoded_len@0.0.0",
  "catalog/jwt/is_b64url_char@0.0.0",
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

test("stdlib jwt: all 10 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_JWT_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("stdlib jwt: end-to-end RFC 7515/7519 Bearer token encode, parse, and decode parity", () => {
  const hdrJson = '{"alg":"HS256","typ":"JWT"}';
  const payJson = '{"sub":"1234567890","name":"Zero","iat":1700000000}';
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  for (const arch of activeArches()) {
    const hdrRaw = enc.encode(hdrJson);
    const payRaw = enc.encode(payJson);
    const sigRaw = new Uint8Array([0xfb, 0xff, 0xbf, 0x00, 0xde, 0xad, 0xbe, 0xef]);

    const encodeSeg = (raw: Uint8Array): Uint8Array => {
      const elen = callRoutine(arch, "catalog/jwt/encoded_len@0.0.0", "encoded_len", [], [
        { kind: "int", value: raw.length },
      ]).result;
      const srcPadded = new Uint8Array(elen);
      srcPadded.set(raw);
      const dst = new Uint8Array(elen);
      const encCall = callRoutine(arch, "catalog/jwt/b64url_encode@0.0.0", "b64url_encode", [dst, srcPadded], [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: elen },
        { kind: "int", value: raw.length },
      ]);
      assert.equal(encCall.result, elen, `${arch}: b64url_encode len`);
      const valid = callRoutine(arch, "catalog/jwt/b64url_valid@0.0.0", "b64url_valid", [encCall.buffers[0]!], [
        { kind: "buf", index: 0 },
        { kind: "int", value: elen },
      ]).result;
      assert.equal(valid, 1, `${arch}: b64url_valid`);
      return encCall.buffers[0]!;
    };

    const hSeg = encodeSeg(hdrRaw);
    const pSeg = encodeSeg(payRaw);
    const sSeg = encodeSeg(sigRaw);
    const tokStr = `${dec.decode(hSeg)}.${dec.decode(pSeg)}.${dec.decode(sSeg)}`;
    const authHeader = enc.encode(`bearer   ${tokStr}`);

    const tokOff = callRoutine(arch, "catalog/jwt/bearer_strip_off@0.0.0", "bearer_strip_off", [authHeader], [
      { kind: "buf", index: 0 },
      { kind: "int", value: authHeader.length },
    ]).result;
    assert.equal(tokOff, 9, `${arch}: bearer_strip_off`);

    const tokBytes = authHeader.slice(tokOff);
    assert.equal(
      callRoutine(arch, "catalog/jwt/compact_valid@0.0.0", "compact_valid", [tokBytes], [
        { kind: "buf", index: 0 },
        { kind: "int", value: tokBytes.length },
      ]).result,
      1,
      `${arch}: compact_valid`,
    );

    const d1 = callRoutine(arch, "catalog/jwt/dot1_off@0.0.0", "dot1_off", [tokBytes], [
      { kind: "buf", index: 0 },
      { kind: "int", value: tokBytes.length },
    ]).result;
    const d2 = callRoutine(arch, "catalog/jwt/dot2_off@0.0.0", "dot2_off", [tokBytes], [
      { kind: "buf", index: 0 },
      { kind: "int", value: tokBytes.length },
    ]).result;
    assert.equal(d1, hSeg.length, `${arch}: dot1_off`);
    assert.equal(d2, hSeg.length + 1 + pSeg.length, `${arch}: dot2_off`);

    const paySeg = tokBytes.slice(d1 + 1, d2);
    const dlen = callRoutine(arch, "catalog/jwt/decoded_len@0.0.0", "decoded_len", [], [
      { kind: "int", value: paySeg.length },
    ]).result;
    assert.equal(dlen, payRaw.length, `${arch}: decoded_len`);

    const decCall = callRoutine(
      arch,
      "catalog/jwt/b64url_decode@0.0.0",
      "b64url_decode",
      [new Uint8Array(paySeg.length), paySeg],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: paySeg.length },
      ],
    );
    assert.equal(decCall.result, payRaw.length, `${arch}: b64url_decode len`);
    assert.equal(dec.decode(decCall.buffers[0]!.slice(0, decCall.result)), payJson, `${arch}: payload JSON`);

    const badTail = enc.encode("Zh");
    assert.equal(
      callRoutine(arch, "catalog/jwt/b64url_decode@0.0.0", "b64url_decode", [new Uint8Array(2), badTail], [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: badTail.length },
      ]).result,
      -1,
      `${arch}: noncanonical tail rejected`,
    );
    assert.equal(
      callRoutine(arch, "catalog/jwt/is_b64url_char@0.0.0", "is_b64url_char", [], [{ kind: "int", value: 45 }]).result,
      1,
    );
    assert.equal(
      callRoutine(arch, "catalog/jwt/is_b64url_char@0.0.0", "is_b64url_char", [], [{ kind: "int", value: 61 }]).result,
      0,
    );
  }
});
