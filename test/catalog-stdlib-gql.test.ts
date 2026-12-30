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

const STDLIB_GQL_BUNDLES: readonly string[] = [
  "catalog/gql/block_string_end_off@0.0.0",
  "catalog/gql/comment_len@0.0.0",
  "catalog/gql/int_val_len@0.0.0",
  "catalog/gql/is_ignored_char@0.0.0",
  "catalog/gql/is_name_continue@0.0.0",
  "catalog/gql/is_name_start@0.0.0",
  "catalog/gql/name_len@0.0.0",
  "catalog/gql/punctuator_len@0.0.0",
  "catalog/gql/skip_ignored@0.0.0",
  "catalog/gql/string_end_off@0.0.0",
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
): number {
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
    return retVal.a | 0;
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
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${relBundle}/${arch} guest error: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${relBundle}/${arch} outcome: ${reply.run.outcome}`);
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

test("stdlib gql: all 10 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_GQL_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("stdlib gql: end-to-end GraphQL document tokenization parity across all active arches", () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const doc = enc.encode(
    '  , # fetch user\n"""desc \\"""hi\\"""\nline2""" query($id: Int = -42) { ...on User { name(tag: "a\\"b") } }',
  );

  for (const arch of activeArches()) {
    const tokens: string[] = [];
    let pos = 0;
    while (pos < doc.length) {
      const slice = doc.slice(pos);
      const skip = callRoutine(arch, "catalog/gql/skip_ignored@0.0.0", "skip_ignored", [slice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: slice.length },
      ]);
      pos += skip;
      if (pos >= doc.length) break;

      const cur = doc.slice(pos);
      const clen = callRoutine(arch, "catalog/gql/comment_len@0.0.0", "comment_len", [cur], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cur.length },
      ]);
      if (clen > 0) {
        pos += clen;
        continue;
      }

      const bEnd = callRoutine(arch, "catalog/gql/block_string_end_off@0.0.0", "block_string_end_off", [cur], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cur.length },
      ]);
      if (bEnd >= 6) {
        tokens.push(`BLOCK:${dec.decode(cur.slice(0, bEnd))}`);
        pos += bEnd;
        continue;
      }

      const sEnd = callRoutine(arch, "catalog/gql/string_end_off@0.0.0", "string_end_off", [cur], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cur.length },
      ]);
      if (sEnd >= 1) {
        tokens.push(`STR:${dec.decode(cur.slice(0, sEnd + 1))}`);
        pos += sEnd + 1;
        continue;
      }

      const plen = callRoutine(arch, "catalog/gql/punctuator_len@0.0.0", "punctuator_len", [cur], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cur.length },
      ]);
      if (plen > 0) {
        tokens.push(dec.decode(cur.slice(0, plen)));
        pos += plen;
        continue;
      }

      const ilen = callRoutine(arch, "catalog/gql/int_val_len@0.0.0", "int_val_len", [cur], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cur.length },
      ]);
      if (ilen > 0) {
        tokens.push(`INT:${dec.decode(cur.slice(0, ilen))}`);
        pos += ilen;
        continue;
      }

      const nlen = callRoutine(arch, "catalog/gql/name_len@0.0.0", "name_len", [cur], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cur.length },
      ]);
      assert.ok(nlen > 0, `${arch}: unexpected byte at offset ${pos}`);
      tokens.push(`NAME:${dec.decode(cur.slice(0, nlen))}`);
      pos += nlen;
    }

    assert.deepEqual(tokens, [
      'BLOCK:"""desc \\"""hi\\"""\nline2"""',
      "NAME:query",
      "(",
      "$",
      "NAME:id",
      ":",
      "NAME:Int",
      "=",
      "INT:-42",
      ")",
      "{",
      "...",
      "NAME:on",
      "NAME:User",
      "{",
      "NAME:name",
      "(",
      "NAME:tag",
      ":",
      'STR:"a\\"b"',
      ")",
      "}",
      "}",
    ]);

    assert.equal(callRoutine(arch, "catalog/gql/is_ignored_char@0.0.0", "is_ignored_char", [], [{ kind: "int", value: 44 }]), 1);
    assert.equal(callRoutine(arch, "catalog/gql/is_name_start@0.0.0", "is_name_start", [], [{ kind: "int", value: 95 }]), 1);
    assert.equal(callRoutine(arch, "catalog/gql/is_name_continue@0.0.0", "is_name_continue", [], [{ kind: "int", value: 57 }]), 1);
  }
});
