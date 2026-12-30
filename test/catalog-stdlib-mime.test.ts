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

const STDLIB_MIME_BUNDLES: readonly string[] = [
  "catalog/mime/header_colon_off@0.0.0",
  "catalog/mime/header_line_end@0.0.0",
  "catalog/mime/is_bcharsnospace@0.0.0",
  "catalog/mime/is_qtext@0.0.0",
  "catalog/mime/is_token_char@0.0.0",
  "catalog/mime/media_type_parse@0.0.0",
  "catalog/mime/multipart_delim_kind@0.0.0",
  "catalog/mime/qprint_decode@0.0.0",
  "catalog/mime/qprint_encode@0.0.0",
  "catalog/mime/qprint_encoded_len@0.0.0",
  "catalog/mime/rfc2047_q_decode@0.0.0",
  "catalog/mime/rfc2047_q_encode@0.0.0",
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

test("all 12 stdlib mime bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_MIME_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${JSON.stringify(val)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("qprint_encode/qprint_decode and rfc2047_q_encode/decode roundtrip across all active architectures", () => {
  const arches = activeArches();
  const samples: readonly Uint8Array[] = [
    new Uint8Array(0),
    ascii("Hello, MIME=100%!\t cafe?\r\n"),
    Uint8Array.from([0x00, 0x09, 0x0a, 0x0d, 0x20, 0x3d, 0x3f, 0x5f, 0x7e, 0x7f, 0x80, 0xff]),
  ];

  for (const src of samples) {
    const cap = Math.max(1, src.length * 3);
    const srcPad = new Uint8Array(cap);
    srcPad.set(src, 0);

    let refQpEnc: Uint8Array | null = null;
    let refQEnc: Uint8Array | null = null;

    for (const arch of arches) {
      const lenRes = callRoutine(arch, "catalog/mime/qprint_encoded_len@0.0.0", "qprint_encoded_len", [src], [
        { kind: "buf", index: 0 },
        { kind: "int", value: src.length },
      ]);
      const encRes = callRoutine(arch, "catalog/mime/qprint_encode@0.0.0", "qprint_encode", [new Uint8Array(cap), srcPad], [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: cap },
        { kind: "int", value: src.length },
      ]);
      assert.equal(encRes.result, lenRes.result);
      const encBytes = encRes.buffers[0]!.slice(0, encRes.result);
      if (refQpEnc === null) refQpEnc = encBytes;
      else assert.deepEqual(encBytes, refQpEnc);

      const decRes = callRoutine(
        arch,
        "catalog/mime/qprint_decode@0.0.0",
        "qprint_decode",
        [new Uint8Array(Math.max(1, encBytes.length)), encBytes],
        [
          { kind: "buf", index: 0 },
          { kind: "buf", index: 1 },
          { kind: "int", value: encBytes.length },
        ],
      );
      assert.equal(decRes.result, src.length);
      assert.deepEqual(decRes.buffers[0]!.slice(0, decRes.result), src);

      const qEncRes = callRoutine(
        arch,
        "catalog/mime/rfc2047_q_encode@0.0.0",
        "rfc2047_q_encode",
        [new Uint8Array(cap), srcPad],
        [
          { kind: "buf", index: 0 },
          { kind: "buf", index: 1 },
          { kind: "int", value: cap },
          { kind: "int", value: src.length },
        ],
      );
      assert.ok(qEncRes.result >= src.length);
      const qEncBytes = qEncRes.buffers[0]!.slice(0, qEncRes.result);
      if (refQEnc === null) refQEnc = qEncBytes;
      else assert.deepEqual(qEncBytes, refQEnc);

      const qDecRes = callRoutine(
        arch,
        "catalog/mime/rfc2047_q_decode@0.0.0",
        "rfc2047_q_decode",
        [new Uint8Array(Math.max(1, qEncBytes.length)), qEncBytes],
        [
          { kind: "buf", index: 0 },
          { kind: "buf", index: 1 },
          { kind: "int", value: qEncBytes.length },
        ],
      );
      assert.equal(qDecRes.result, src.length);
      assert.deepEqual(qDecRes.buffers[0]!.slice(0, qDecRes.result), src);
    }
  }
});

test("media_type_parse, header_colon_off, header_line_end, and multipart_delim_kind agree across all active architectures", () => {
  const arches = activeArches();

  const mtCases: readonly { input: string; ok: number; spans: readonly number[] }[] = [
    { input: "text/plain", ok: 1, spans: [0, 4, 5, 5, 10, 0] },
    { input: "  multipart/form-data ; boundary=abc", ok: 1, spans: [2, 9, 12, 9, 23, 13] },
    { input: "application/ld+json;", ok: 1, spans: [0, 11, 12, 7, 20, 0] },
    { input: "text/", ok: 0, spans: [0, 0, 0, 0, 0, 0] },
    { input: "text /plain", ok: 0, spans: [0, 0, 0, 0, 0, 0] },
  ];

  for (const tc of mtCases) {
    const b = ascii(tc.input);
    for (const arch of arches) {
      const out = new Uint8Array(24).fill(0xff);
      const res = callRoutine(arch, "catalog/mime/media_type_parse@0.0.0", "media_type_parse", [b, out], [
        { kind: "buf", index: 0 },
        { kind: "int", value: b.length },
        { kind: "buf", index: 1 },
      ]);
      assert.equal(res.result, tc.ok, `${arch} ${tc.input}`);
      assert.deepEqual(decodeU32s(res.buffers[1]!), tc.spans, `${arch} ${tc.input}`);
    }
  }

  const headerSamples = [
    { s: "Content-Type: text/plain\r\nFrom: a", colon: 12, lineEnd: 24 },
    { s: "Subject: one\r\n two\r\n\tthree\r\nNext: 1", colon: 7, lineEnd: 26 },
    { s: "Bad Header: x\nY: 2", colon: -1, lineEnd: 13 },
  ];
  for (const hs of headerSamples) {
    const b = ascii(hs.s);
    for (const arch of arches) {
      assert.equal(
        callRoutine(arch, "catalog/mime/header_colon_off@0.0.0", "header_colon_off", [b], [
          { kind: "buf", index: 0 },
          { kind: "int", value: b.length },
        ]).result,
        hs.colon,
      );
      assert.equal(
        callRoutine(arch, "catalog/mime/header_line_end@0.0.0", "header_line_end", [b], [
          { kind: "buf", index: 0 },
          { kind: "int", value: b.length },
        ]).result,
        hs.lineEnd,
      );
    }
  }

  for (const [s, kind] of [
    ["--part1", 1],
    ["--part1--", 2],
    ["----", 1],
    ["--", 0],
    ["body", 0],
  ] as const) {
    const b = ascii(s);
    for (const arch of arches) {
      assert.equal(
        callRoutine(arch, "catalog/mime/multipart_delim_kind@0.0.0", "multipart_delim_kind", [b], [
          { kind: "buf", index: 0 },
          { kind: "int", value: b.length },
        ]).result,
        kind,
      );
    }
  }
});
