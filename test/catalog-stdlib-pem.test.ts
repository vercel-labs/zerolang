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

const STDLIB_PEM_BUNDLES: readonly string[] = [
  "catalog/pem/begin_find@0.0.0",
  "catalog/pem/body_decode@0.0.0",
  "catalog/pem/decoded_len@0.0.0",
  "catalog/pem/end_find@0.0.0",
  "catalog/pem/is_base64_ws_char@0.0.0",
  "catalog/pem/is_begin_line@0.0.0",
  "catalog/pem/is_end_line@0.0.0",
  "catalog/pem/is_label_char@0.0.0",
  "catalog/pem/is_pem_body_valid@0.0.0",
  "catalog/pem/label_end_off@0.0.0",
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
  const regNames = arch === "arm64" ? ["x0", "x1", "x2"] : ["rdi", "rsi", "rdx"];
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

test("stdlib pem: all 10 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_PEM_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("stdlib pem: full RFC 7468 document framing and Base64 body decode agree across all active arches", () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const docStr = "preamble\n-----BEGIN CERTIFICATE-----\r\nZm9v\r\nYmFy\r\n-----END CERTIFICATE-----\n";
  const doc = enc.encode(docStr);

  for (const arch of activeArches()) {
    const begOff = callRoutine(arch, "catalog/pem/begin_find@0.0.0", "begin_find", [doc], [
      { kind: "buf", index: 0 },
      { kind: "int", value: doc.length },
    ]).result;
    assert.equal(begOff, 9, `${arch}: begin_find`);

    const beginSlice = doc.slice(begOff);
    assert.equal(
      callRoutine(arch, "catalog/pem/is_begin_line@0.0.0", "is_begin_line", [beginSlice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: beginSlice.length },
      ]).result,
      1,
      `${arch}: is_begin_line`,
    );

    const lblEnd = callRoutine(arch, "catalog/pem/label_end_off@0.0.0", "label_end_off", [beginSlice], [
      { kind: "buf", index: 0 },
      { kind: "int", value: beginSlice.length },
    ]).result;
    assert.equal(dec.decode(beginSlice.slice(11, lblEnd)), "CERTIFICATE", `${arch}: label`);

    const bodyStart = begOff + lblEnd + 5 + 2; // past "-----\r\n"
    const rest = doc.slice(bodyStart);
    const endRel = callRoutine(arch, "catalog/pem/end_find@0.0.0", "end_find", [rest], [
      { kind: "buf", index: 0 },
      { kind: "int", value: rest.length },
    ]).result;
    assert.ok(endRel > 0, `${arch}: end_find`);

    const endSlice = rest.slice(endRel);
    assert.equal(
      callRoutine(arch, "catalog/pem/is_end_line@0.0.0", "is_end_line", [endSlice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: endSlice.length },
      ]).result,
      1,
      `${arch}: is_end_line`,
    );

    const body = rest.slice(0, endRel);
    assert.equal(
      callRoutine(arch, "catalog/pem/is_pem_body_valid@0.0.0", "is_pem_body_valid", [body], [
        { kind: "buf", index: 0 },
        { kind: "int", value: body.length },
      ]).result,
      1,
      `${arch}: is_pem_body_valid`,
    );

    const dlen = callRoutine(arch, "catalog/pem/decoded_len@0.0.0", "decoded_len", [body], [
      { kind: "buf", index: 0 },
      { kind: "int", value: body.length },
    ]).result;
    assert.equal(dlen, 6, `${arch}: decoded_len`);

    const decoded = callRoutine(
      arch,
      "catalog/pem/body_decode@0.0.0",
      "body_decode",
      [new Uint8Array(body.length), body],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: body.length },
      ],
    );
    assert.equal(decoded.result, 6, `${arch}: body_decode len`);
    assert.equal(dec.decode(decoded.buffers[0]!.slice(0, 6)), "foobar", `${arch}: body_decode payload`);
  }
});
