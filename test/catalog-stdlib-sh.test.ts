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

const STDLIB_SH_BUNDLES: readonly string[] = [
  "catalog/sh/assign_eq_off@0.0.0",
  "catalog/sh/comment_len@0.0.0",
  "catalog/sh/double_quote_end@0.0.0",
  "catalog/sh/is_metachar@0.0.0",
  "catalog/sh/needs_quoting@0.0.0",
  "catalog/sh/operator_len@0.0.0",
  "catalog/sh/shebang_interp_off@0.0.0",
  "catalog/sh/single_quote_end@0.0.0",
  "catalog/sh/var_name_valid@0.0.0",
  "catalog/sh/word_end_off@0.0.0",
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

test("stdlib sh: all 10 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_SH_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("stdlib sh: end-to-end POSIX shell script lexing, quoting, and shebang parity", () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const shebang = enc.encode("#! /usr/bin/env sh\n");
  const cmd = enc.encode(`FOO='a b' cmd "x\\"y" && echo ok # done\n`);

  for (const arch of activeArches()) {
    const interpOff = callRoutine(arch, "catalog/sh/shebang_interp_off@0.0.0", "shebang_interp_off", [shebang], [
      { kind: "buf", index: 0 },
      { kind: "int", value: shebang.length },
    ]);
    assert.equal(interpOff, 3, `${arch}: shebang_interp_off`);
    assert.equal(dec.decode(shebang.slice(interpOff, interpOff + 12)), "/usr/bin/env");

    const w0 = callRoutine(arch, "catalog/sh/word_end_off@0.0.0", "word_end_off", [cmd], [
      { kind: "buf", index: 0 },
      { kind: "int", value: cmd.length },
    ]);
    const assignWord = cmd.slice(0, w0);
    assert.equal(dec.decode(assignWord), "FOO='a b'");

    const eqOff = callRoutine(arch, "catalog/sh/assign_eq_off@0.0.0", "assign_eq_off", [assignWord], [
      { kind: "buf", index: 0 },
      { kind: "int", value: assignWord.length },
    ]);
    assert.equal(eqOff, 3, `${arch}: assign_eq_off`);
    const varName = assignWord.slice(0, eqOff);
    assert.equal(
      callRoutine(arch, "catalog/sh/var_name_valid@0.0.0", "var_name_valid", [varName], [
        { kind: "buf", index: 0 },
        { kind: "int", value: varName.length },
      ]),
      1,
      `${arch}: var_name_valid`,
    );

    const sqSlice = assignWord.slice(eqOff + 1);
    assert.equal(
      callRoutine(arch, "catalog/sh/single_quote_end@0.0.0", "single_quote_end", [sqSlice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: sqSlice.length },
      ]),
      4,
      `${arch}: single_quote_end`,
    );

    const dqSlice = enc.encode('"x\\"y"');
    assert.equal(
      callRoutine(arch, "catalog/sh/double_quote_end@0.0.0", "double_quote_end", [dqSlice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: dqSlice.length },
      ]),
      5,
      `${arch}: double_quote_end`,
    );

    const opSlice = enc.encode("&& echo");
    assert.equal(
      callRoutine(arch, "catalog/sh/operator_len@0.0.0", "operator_len", [opSlice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: opSlice.length },
      ]),
      2,
      `${arch}: operator_len`,
    );

    const cmtSlice = enc.encode("# done\nnext");
    assert.equal(
      callRoutine(arch, "catalog/sh/comment_len@0.0.0", "comment_len", [cmtSlice], [
        { kind: "buf", index: 0 },
        { kind: "int", value: cmtSlice.length },
      ]),
      6,
      `${arch}: comment_len`,
    );

    const safeArg = enc.encode("/usr/bin/env");
    const unsafeArg = enc.encode("a b");
    assert.equal(
      callRoutine(arch, "catalog/sh/needs_quoting@0.0.0", "needs_quoting", [safeArg], [
        { kind: "buf", index: 0 },
        { kind: "int", value: safeArg.length },
      ]),
      0,
    );
    assert.equal(
      callRoutine(arch, "catalog/sh/needs_quoting@0.0.0", "needs_quoting", [unsafeArg], [
        { kind: "buf", index: 0 },
        { kind: "int", value: unsafeArg.length },
      ]),
      1,
    );
    assert.equal(callRoutine(arch, "catalog/sh/is_metachar@0.0.0", "is_metachar", [], [{ kind: "int", value: 124 }]), 1);
    assert.equal(callRoutine(arch, "catalog/sh/is_metachar@0.0.0", "is_metachar", [], [{ kind: "int", value: 65 }]), 0);
  }
});
