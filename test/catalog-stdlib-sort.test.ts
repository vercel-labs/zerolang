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
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const SORT_BUNDLES: readonly string[] = [
  "catalog/sort/bsearch_u64@0.0.0",
  "catalog/sort/bsearch_u8@0.0.0",
  "catalog/sort/dedup_u32@0.0.0",
  "catalog/sort/dedup_u64@0.0.0",
  "catalog/sort/dedup_u8@0.0.0",
  "catalog/sort/is_sorted_u32@0.0.0",
  "catalog/sort/is_sorted_u64@0.0.0",
  "catalog/sort/is_sorted_u8@0.0.0",
  "catalog/sort/is_unique_sorted_u32@0.0.0",
  "catalog/sort/is_unique_sorted_u64@0.0.0",
  "catalog/sort/lower_bound_u32@0.0.0",
  "catalog/sort/lower_bound_u64@0.0.0",
  "catalog/sort/reverse_u32@0.0.0",
  "catalog/sort/reverse_u64@0.0.0",
  "catalog/sort/reverse_u8@0.0.0",
  "catalog/sort/upper_bound_u32@0.0.0",
  "catalog/sort/upper_bound_u64@0.0.0",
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

function u64Hex(n: bigint): string {
  return "0x" + BigInt.asUintN(64, n).toString(16);
}

function callBufRoutine(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  bufHex: string,
  count: number,
  extra?: { value: bigint; wasmType: "i32" | "i64" },
  rw = false,
): { ret: number; outHex: string } {
  const buf = Uint8Array.from(Buffer.from(bufHex, "hex"));
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(buf, 16);
    const wArgs: WasmValue[] = [i32Val(16), i32Val(count)];
    if (extra) {
      if (extra.wasmType === "i64") {
        const v = BigInt.asUintN(64, extra.value);
        wArgs.push(i64Val(Number(v & 0xffffffffn) | 0, Number((v >> 32n) & 0xffffffffn) | 0));
      } else {
        wArgs.push(i32Val(Number(extra.value)));
      }
    }
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return { ret: retVal.a | 0, outHex: Buffer.from(mem.bytes.slice(16, 16 + buf.length)).toString("hex") };
  }
  const regNames = arch === "arm64" ? ["x0", "x1", "x2"] : ["rdi", "rsi", "rdx"];
  const regs: Record<string, string> = {
    [regNames[0]!]: "input+0x0",
    [regNames[1]!]: u64Hex(BigInt(count)),
  };
  if (extra) regs[regNames[2]!] = u64Hex(extra.value);
  const reply = runGuest({
    code,
    stdin: buf,
    limits: GUEST_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: rw,
    dumpInput: rw,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  const ret = Number(BigInt.asIntN(64, BigInt(reply.run.result)));
  const outHex = rw && reply.inputAfter ? Buffer.from(reply.inputAfter.slice(0, buf.length)).toString("hex") : bufHex;
  return { ret, outHex };
}

test("Area 4 sort catalog validation: all 17 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(SORT_BUNDLES.length, 17);
  for (const rel of SORT_BUNDLES) {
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

test("Area 4 sort binary search, sortedness, reverse, and dedup cross-arch execution parity", () => {
  const arches = activeArches();
  const u32Arr = "01000000050000000500000009000000";
  const u64Arr = "010000000000000005000000000000000500000000000000ffffffffffffffff";
  for (const arch of arches) {
    assert.equal(callBufRoutine(arch, "catalog/sort/bsearch_u64@0.0.0", "bsearch_u64", u64Arr, 4, { value: -1n, wasmType: "i64" }).ret, 3);
    assert.equal(callBufRoutine(arch, "catalog/sort/lower_bound_u32@0.0.0", "lower_bound_u32", u32Arr, 4, { value: 5n, wasmType: "i32" }).ret, 1);
    assert.equal(callBufRoutine(arch, "catalog/sort/upper_bound_u32@0.0.0", "upper_bound_u32", u32Arr, 4, { value: 5n, wasmType: "i32" }).ret, 3);
    assert.equal(callBufRoutine(arch, "catalog/sort/lower_bound_u64@0.0.0", "lower_bound_u64", u64Arr, 4, { value: 5n, wasmType: "i64" }).ret, 1);
    assert.equal(callBufRoutine(arch, "catalog/sort/upper_bound_u64@0.0.0", "upper_bound_u64", u64Arr, 4, { value: 5n, wasmType: "i64" }).ret, 3);

    assert.equal(callBufRoutine(arch, "catalog/sort/is_sorted_u32@0.0.0", "is_sorted_u32", u32Arr, 4).ret, 1);
    assert.equal(callBufRoutine(arch, "catalog/sort/is_sorted_u64@0.0.0", "is_sorted_u64", u64Arr, 4).ret, 1);
    assert.equal(callBufRoutine(arch, "catalog/sort/is_unique_sorted_u32@0.0.0", "is_unique_sorted_u32", u32Arr, 4).ret, 0);
    assert.equal(callBufRoutine(arch, "catalog/sort/is_unique_sorted_u64@0.0.0", "is_unique_sorted_u64", u64Arr, 4).ret, 0);

    const r8 = callBufRoutine(arch, "catalog/sort/reverse_u8@0.0.0", "reverse_u8", "0102030405", 5, undefined, true);
    assert.equal(r8.ret, 5);
    assert.equal(r8.outHex, "0504030201");

    const r32 = callBufRoutine(arch, "catalog/sort/reverse_u32@0.0.0", "reverse_u32", "010000000200000003000000", 3, undefined, true);
    assert.equal(r32.ret, 3);
    assert.equal(r32.outHex, "030000000200000001000000");

    const r64 = callBufRoutine(arch, "catalog/sort/reverse_u64@0.0.0", "reverse_u64", "01000000000000000200000000000000", 2, undefined, true);
    assert.equal(r64.ret, 2);
    assert.equal(r64.outHex, "02000000000000000100000000000000");

    const d8 = callBufRoutine(arch, "catalog/sort/dedup_u8@0.0.0", "dedup_u8", "6161626263", 5, undefined, true);
    assert.equal(d8.ret, 3);
    assert.equal(d8.outHex.slice(0, 6), "616263");

    const d32 = callBufRoutine(arch, "catalog/sort/dedup_u32@0.0.0", "dedup_u32", u32Arr, 4, undefined, true);
    assert.equal(d32.ret, 3);
    assert.equal(d32.outHex.slice(0, 24), "010000000500000009000000");

    const d64 = callBufRoutine(arch, "catalog/sort/dedup_u64@0.0.0", "dedup_u64", u64Arr, 4, undefined, true);
    assert.equal(d64.ret, 3);
    assert.equal(d64.outHex.slice(0, 48), "01000000000000000500000000000000ffffffffffffffff");
  }
});
