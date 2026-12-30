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

const STDLIB_HTML_BUNDLES: readonly string[] = [
  "catalog/html/char_ref_decode@0.0.0",
  "catalog/html/escape_len@0.0.0",
  "catalog/html/escape_text@0.0.0",
  "catalog/html/is_attr_name_char@0.0.0",
  "catalog/html/is_tag_name_start@0.0.0",
  "catalog/html/is_unquoted_attr_val_char@0.0.0",
  "catalog/html/is_void_tag@0.0.0",
  "catalog/html/is_ws@0.0.0",
  "catalog/html/tag_end_off@0.0.0",
  "catalog/html/tag_kind@0.0.0",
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

test("stdlib html: all 10 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_HTML_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("stdlib html: escape_len, escape_text, char_ref_decode, tag_kind, tag_end_off, and is_void_tag agree across all active arches", () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const sample = enc.encode(`<a title="x>y" data-k='&'>`);

  for (const arch of activeArches()) {
    const kindCall = callRoutine(arch, "catalog/html/tag_kind@0.0.0", "tag_kind", [sample], [
      { kind: "buf", index: 0 },
      { kind: "int", value: sample.length },
    ]);
    assert.equal(kindCall.result, 1, `${arch}: tag_kind start tag`);

    const endCall = callRoutine(arch, "catalog/html/tag_end_off@0.0.0", "tag_end_off", [sample], [
      { kind: "buf", index: 0 },
      { kind: "int", value: sample.length },
    ]);
    assert.equal(endCall.result, sample.length - 1, `${arch}: quote-aware tag_end_off`);

    const voidBr = enc.encode("IMG");
    const voidCall = callRoutine(arch, "catalog/html/is_void_tag@0.0.0", "is_void_tag", [voidBr], [
      { kind: "buf", index: 0 },
      { kind: "int", value: voidBr.length },
    ]);
    assert.equal(voidCall.result, 1, `${arch}: IMG is void`);

    const lenCall = callRoutine(arch, "catalog/html/escape_len@0.0.0", "escape_len", [sample], [
      { kind: "buf", index: 0 },
      { kind: "int", value: sample.length },
    ]);
    const bufLen = lenCall.result;
    assert.equal(bufLen, 57, `${arch}: escape_len`);

    const paddedSrc = new Uint8Array(bufLen);
    paddedSrc.set(sample, 0);
    const escCall = callRoutine(
      arch,
      "catalog/html/escape_text@0.0.0",
      "escape_text",
      [new Uint8Array(bufLen), paddedSrc],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: bufLen },
        { kind: "int", value: sample.length },
      ],
    );
    assert.equal(escCall.result, bufLen, `${arch}: escape_text written`);
    const escaped = dec.decode(escCall.buffers[0]!);
    assert.equal(escaped, "&lt;a title=&quot;x&gt;y&quot; data-k=&#39;&amp;&#39;&gt;", `${arch}: escaped text`);

    // Decode the leading &lt; character reference produced by escape_text
    const refCall = callRoutine(
      arch,
      "catalog/html/char_ref_decode@0.0.0",
      "char_ref_decode",
      [escCall.buffers[0]!, new Uint8Array(8)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: bufLen },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(refCall.result, 1, `${arch}: char_ref_decode ok`);
    const view = new DataView(refCall.buffers[1]!.buffer, refCall.buffers[1]!.byteOffset, 8);
    assert.equal(view.getUint32(0, true), 60, `${arch}: decoded '<'`);
    assert.equal(view.getUint32(4, true), 4, `${arch}: consumed 4 bytes`);

    // Reject > U+10FFFF and u32-overflow aliases without modifying output
    for (const bad of ["&#x110000;", "&#1114112;", "&#4294967361;"]) {
      const badBytes = enc.encode(bad);
      const sentinel = new Uint8Array(8).fill(0xaa);
      const badCall = callRoutine(
        arch,
        "catalog/html/char_ref_decode@0.0.0",
        "char_ref_decode",
        [badBytes, sentinel],
        [
          { kind: "buf", index: 0 },
          { kind: "int", value: badBytes.length },
          { kind: "buf", index: 1 },
        ],
      );
      assert.equal(badCall.result, 0, `${arch}: must reject ${bad}`);
      assert.deepEqual(Array.from(badCall.buffers[1]!), Array.from(sentinel), `${arch}: out unchanged for ${bad}`);
    }
  }
});
