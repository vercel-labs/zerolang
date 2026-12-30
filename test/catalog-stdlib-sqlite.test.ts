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

const SQLITE_BUNDLES: readonly string[] = [
  "catalog/sqlite/btree_page_kind@0.0.0",
  "catalog/sqlite/encoding_kind@0.0.0",
  "catalog/sqlite/has_magic@0.0.0",
  "catalog/sqlite/page_size_from_hdr@0.0.0",
  "catalog/sqlite/page_size_valid@0.0.0",
  "catalog/sqlite/serial_type_size@0.0.0",
  "catalog/sqlite/hdr_usable_size@0.0.0",
  "catalog/sqlite/hdr_page_count@0.0.0",
  "catalog/sqlite/hdr_schema_version@0.0.0",
  "catalog/sqlite/hdr_is_wal_mode@0.0.0",
  "catalog/sqlite/varint_len@0.0.0",
  "catalog/sqlite/varint_decode_u64@0.0.0",
  "catalog/sqlite/btree_hdr_size@0.0.0",
  "catalog/sqlite/btree_right_child@0.0.0",
  "catalog/sqlite/btree_cell_count@0.0.0",
  "catalog/sqlite/btree_cell_ptr@0.0.0",
  "catalog/sqlite/wal_hdr_valid@0.0.0",
  "catalog/sqlite/wal_checksum_step_le@0.0.0",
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
): number | bigint {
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
    if (wasmRetType === "i64") {
      assert.equal(retVal.tag, VAL_I64);
      const u = (BigInt(retVal.b >>> 0) << 32n) | BigInt(retVal.a >>> 0);
      return BigInt.asIntN(64, u);
    }
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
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
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${relBundle} outcome=${reply.run.outcome}`);
  const raw = BigInt.asIntN(64, BigInt(reply.run.result));
  return wasmRetType === "i64" ? raw : Number(raw);
}

function fromHex(h: string): Uint8Array {
  return Uint8Array.from(Buffer.from(h, "hex"));
}

test("Area 33 sqlite catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(SQLITE_BUNDLES.length, 18);
  for (const rel of SQLITE_BUNDLES) {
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

test("Area 33 sqlite header + varint + B-tree + WAL cross-arch execution parity", () => {
  const arches = activeArches();
  // Synthetic 100-byte SQLite 3 WAL-mode header: page_size=4096, write/read=2/2, reserved=16, pages=1024, schema=4
  const hdr = new Uint8Array(100);
  hdr.set(new TextEncoder().encode("SQLite format 3\0"), 0);
  hdr[16] = 0x10;
  hdr[17] = 0x00; // 4096
  hdr[18] = 2;
  hdr[19] = 2; // WAL
  hdr[20] = 16; // reserved
  hdr[28] = 0;
  hdr[29] = 0;
  hdr[30] = 0x04;
  hdr[31] = 0x00; // 1024 pages
  hdr[47] = 4; // schema format 4

  const leafPage = fromHex("0d000000020010000018001000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  const intPage = fromHex("05000000010010000000002a");
  const walHdr = fromHex("377f0682002de218000010000000000111223344556677880000000000000000");
  const walData = fromHex("01000000020000000a00000014000000");

  for (const arch of arches) {
    assert.equal(callRoutine(arch, "catalog/sqlite/has_magic@0.0.0", "has_magic", [hdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 100 }]), 1);
    assert.equal(callRoutine(arch, "catalog/sqlite/page_size_from_hdr@0.0.0", "page_size_from_hdr", [hdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 100 }]), 4096);
    assert.equal(callRoutine(arch, "catalog/sqlite/hdr_usable_size@0.0.0", "hdr_usable_size", [hdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 100 }]), 4080);
    assert.equal(callRoutine(arch, "catalog/sqlite/hdr_page_count@0.0.0", "hdr_page_count", [hdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 100 }], "i64"), 1024n);
    assert.equal(callRoutine(arch, "catalog/sqlite/hdr_schema_version@0.0.0", "hdr_schema_version", [hdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 100 }]), 4);
    assert.equal(callRoutine(arch, "catalog/sqlite/hdr_is_wal_mode@0.0.0", "hdr_is_wal_mode", [hdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 100 }]), 1);

    const vbuf = fromHex("ff7f");
    assert.equal(callRoutine(arch, "catalog/sqlite/varint_len@0.0.0", "varint_len", [vbuf], [{ kind: "buf", index: 0 }, { kind: "int", value: 2 }]), 2);
    assert.equal(callRoutine(arch, "catalog/sqlite/varint_decode_u64@0.0.0", "varint_decode_u64", [vbuf], [{ kind: "buf", index: 0 }, { kind: "int", value: 2 }], "i64"), 16383n);

    assert.equal(callRoutine(arch, "catalog/sqlite/btree_hdr_size@0.0.0", "btree_hdr_size", [], [{ kind: "int", value: 0x05 }]), 12);
    assert.equal(callRoutine(arch, "catalog/sqlite/btree_right_child@0.0.0", "btree_right_child", [intPage], [{ kind: "buf", index: 0 }, { kind: "int", value: 12 }], "i64"), 42n);
    assert.equal(callRoutine(arch, "catalog/sqlite/btree_cell_count@0.0.0", "btree_cell_count", [leafPage], [{ kind: "buf", index: 0 }, { kind: "int", value: 30 }]), 2);
    assert.equal(callRoutine(arch, "catalog/sqlite/btree_cell_ptr@0.0.0", "btree_cell_ptr", [leafPage], [{ kind: "buf", index: 0 }, { kind: "int", value: 30 }, { kind: "int", value: 0 }]), 24);
    assert.equal(callRoutine(arch, "catalog/sqlite/btree_cell_ptr@0.0.0", "btree_cell_ptr", [leafPage], [{ kind: "buf", index: 0 }, { kind: "int", value: 30 }, { kind: "int", value: 1 }]), 16);

    assert.equal(callRoutine(arch, "catalog/sqlite/wal_hdr_valid@0.0.0", "wal_hdr_valid", [walHdr], [{ kind: "buf", index: 0 }, { kind: "int", value: 32 }]), 1);
    assert.equal(
      callRoutine(arch, "catalog/sqlite/wal_checksum_step_le@0.0.0", "wal_checksum_step_le", [walData], [
        { kind: "buf", index: 0 },
        { kind: "int", value: 16 },
        { kind: "int", value: 0n, wasmType: "i64" },
      ], "i64"),
      158913789966n,
    );
  }
});
