import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { verifyCatalogBundleShadow } from "../src/catalog/verify-ir.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const TCP_DIR = join(ROOT, "catalog", "tcp");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(TCP_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`${name}/wasm32 parse failed: ${parsed.error.message}`);
  const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
  if (!decoded.ok) throw new Error(`${name}/wasm32 decode failed: ${decoded.error}`);
  const inst = instantiateModule(decoded.module);
  if (!inst.ok) throw new Error(`${name}/wasm32 instantiate failed: ${inst.error}: ${inst.detail}`);
  const mem = inst.instance.memories[0]?.bytes ?? null;
  return {
    mem,
    call(args: WasmValue[]): WasmValue {
      const res = callExport(inst.instance, name, args);
      assert.equal(res.status, "returned", `${name}/wasm32 call failed: ${res.status}`);
      return res.values[0]!;
    },
  };
}

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function asI64(v: WasmValue): bigint {
  assert.equal(v.tag, VAL_I64);
  return (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
}

test("Stdlib Area (tcp): all 12 bundles validate in v3 layout (x86_64, arm64, wasm32), have 0 IR shadow diffs, and pass qualifyCatalog", () => {
  const entries = readdirSync(TCP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 12, "expected 12 catalog/tcp bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(TCP_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
      if (arch !== "wasm32") {
        const sh = verifyCatalogBundleShadow(adir);
        assert.equal(sh.diff, null, `${entry}/${arch} had IR shadow diff: ${JSON.stringify(sh.diff)}`);
      }
    }
  }

  const qual = qualifyCatalog(TCP_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/tcp bundles must qualify cleanly");
});

test("Stdlib Area (tcp): composed RFC 9293 TCP header parse, port class, handshake flags, modular seq_lt, and full 64 KiB wasm32 bounds", () => {
  const hdr = Buffer.from("c00101bbfffffff0000000015012faf000000000", "hex");
  const srcPort = loadWasm("src_port");
  const dstPort = loadWasm("dst_port");
  const portCls = loadWasm("port_class");
  const seqNum = loadWasm("seq_num");
  const ackNum = loadWasm("ack_num");
  const doff = loadWasm("data_offset_bytes");
  const flagsOf = loadWasm("flags_of");
  const synAck = loadWasm("is_syn_ack");
  const synOnly = loadWasm("is_syn_only");
  const winSz = loadWasm("window_size");
  const seqLt = loadWasm("seq_lt");
  const udpLen = loadWasm("udp_dgram_len");

  // Place header at top of 64 KiB linear memory (offset 65516, len 20 -> 65536)
  for (const m of [srcPort, dstPort, seqNum, ackNum, doff, flagsOf, winSz]) {
    m.mem!.set(hdr, 65516);
  }
  const sp = asI32(srcPort.call([i32Val(65516), i32Val(20)]));
  const dp = asI32(dstPort.call([i32Val(65516), i32Val(20)]));
  assert.equal(sp, 0xc001);
  assert.equal(dp, 443);
  assert.equal(asI32(portCls.call([i32Val(sp)])), 3); // ephemeral
  assert.equal(asI32(portCls.call([i32Val(dp)])), 1); // system/well-known
  assert.equal(asI32(doff.call([i32Val(65516), i32Val(20)])), 20);
  const fl = asI32(flagsOf.call([i32Val(65516), i32Val(20)]));
  assert.equal(fl, 0x12);
  assert.equal(asI32(synAck.call([i32Val(fl)])), 1);
  assert.equal(asI32(synOnly.call([i32Val(fl)])), 0);
  assert.equal(asI32(winSz.call([i32Val(65516), i32Val(20)])), 64240);

  const sq = asI64(seqNum.call([i32Val(65516), i32Val(20)]));
  const ak = asI64(ackNum.call([i32Val(65516), i32Val(20)]));
  assert.equal(sq, 0xfffffff0n);
  assert.equal(ak, 1n);
  assert.equal(asI32(seqLt.call([i32Val(Number(sq) | 0), i32Val(Number(ak) | 0)])), 1); // wraparound <
  assert.equal(asI32(seqLt.call([i32Val(Number(ak) | 0), i32Val(Number(sq) | 0)])), 0);

  // OOB at offset 65517, len 20 fails closed (-1)
  assert.equal(asI32(srcPort.call([i32Val(65517), i32Val(20)])), -1);
  assert.equal(asI32(flagsOf.call([i32Val(65517), i32Val(20)])), -1);

  // UDP datagram length at offset 65528, len 8
  udpLen.mem!.set(Buffer.from("0035003500080000", "hex"), 65528);
  assert.equal(asI32(udpLen.call([i32Val(65528), i32Val(8)])), 8);
  assert.equal(asI32(udpLen.call([i32Val(65529), i32Val(8)])), -1);
});

test("Stdlib Area (tcp): all 8 native buffer specs evaluate cleanly under spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-tcp-speceval-"));
  try {
    const bufRoutines: Array<[string, string, number]> = [
      ["data_offset_bytes", "hdr_len", 19],
      ["flags_of", "flags", 19],
      ["udp_dgram_len", "ulen", 7],
      ["src_port", "port", 19],
      ["dst_port", "port", 19],
      ["window_size", "win", 19],
      ["seq_num", "seq", 19],
      ["ack_num", "ack", 19],
    ];
    for (const [name, retName, shortLen] of bufRoutines) {
      const dir = join(TCP_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cPath = join(tmp, `${name}.contract.json`);
      const casesPath = join(tmp, `${name}.cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(
        casesPath,
        JSON.stringify({
          cases: [
            { name: "empty_0b", inputs: { buf_hex: "", len: 0 }, expected: { [retName]: "0xffffffffffffffff" } },
            { name: "short", inputs: { buf_hex: "00".repeat(shortLen), len: shortLen }, expected: { [retName]: "0xffffffffffffffff" } },
          ],
        }),
      );
      const ev = JSON.parse(
        execFileSync(
          "node",
          ["src/cli.ts", "spec-eval", "--spec", join(dir, "spec.json"), "--contract", cPath, "--cases", casesPath, "--json"],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(ev.ok, true, `${name} spec-eval failed`);
      assert.equal(ev.failed, 0, `${name} spec-eval had failures`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (tcp): all 12 routines (36/36 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-tcp-z3-"));
  try {
    const entries = readdirSync(TCP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(TCP_DIR, entry);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        );
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
      const parsed = parseHexInput(hex);
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wasmPath,
            "--func",
            name,
            "--spec",
            join(dir, "wasm32", "spec.json"),
            "--solver",
            "z3",
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
