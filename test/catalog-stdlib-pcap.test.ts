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
const PCAP_DIR = join(ROOT, "catalog", "pcap");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(PCAP_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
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

test("Stdlib Area (pcap): all 12 bundles validate in v3 layout (x86_64, arm64, wasm32), have 0 IR shadow diffs, and pass qualifyCatalog", () => {
  const entries = readdirSync(PCAP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 12, "expected 12 catalog/pcap bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(PCAP_DIR, entry);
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

  const qual = qualifyCatalog(PCAP_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/pcap bundles must qualify cleanly");
});

test("Stdlib Area (pcap): composed libpcap global + packet record + PCAPng SHB pipeline and full 64 KiB wasm32 bounds", () => {
  // Classic LE ns PCAP global header placed at top of 64 KiB memory (offset 65512, len 24 -> 65536)
  const ghdr = Buffer.from("4d3cb2a10200040000000000000000000000040014010000", "hex");
  const magicK = loadWasm("magic_kind");
  const isNano = loadWasm("is_nano_magic");
  const maj = loadWasm("version_major_le");
  const min = loadWasm("version_minor_le");
  const snap = loadWasm("snaplen_le");
  const ltLe = loadWasm("linktype_le");
  const ltK = loadWasm("linktype_kind");
  const capLe = loadWasm("pkt_caplen_le");
  const origLe = loadWasm("pkt_origlen_le");
  const capOk = loadWasm("pkt_hdr_caplen_ok");
  const isShb = loadWasm("is_pcapng_shb");
  const blkLen = loadWasm("pcapng_block_len_le");

  for (const m of [magicK, isNano, maj, min, snap, ltLe]) m.mem!.set(ghdr, 65512);
  assert.equal(asI32(magicK.call([i32Val(65512), i32Val(24)])), 3); // LE ns
  assert.equal(asI32(isNano.call([i32Val(65512), i32Val(24)])), 1);
  assert.equal(asI32(maj.call([i32Val(65512), i32Val(24)])), 2);
  assert.equal(asI32(min.call([i32Val(65512), i32Val(24)])), 4);
  const snapVal = asI64(snap.call([i32Val(65512), i32Val(24)]));
  assert.equal(snapVal, 262144n);
  const ltVal = asI64(ltLe.call([i32Val(65512), i32Val(24)]));
  assert.equal(ltVal, 276n);
  assert.equal(asI32(ltK.call([i32Val(Number(ltVal))])), 6); // Linux SLL2

  // OOB at offset 65513 fails closed
  assert.equal(asI32(magicK.call([i32Val(65513), i32Val(24)])), 0);
  assert.equal(asI32(maj.call([i32Val(65513), i32Val(24)])), -1);

  // Classic 16B packet record header at offset 65520
  const pkt = Buffer.from("000000000000000060000000dc050000", "hex");
  capLe.mem!.set(pkt, 65520);
  origLe.mem!.set(pkt, 65520);
  const cl = asI64(capLe.call([i32Val(65520), i32Val(16)]));
  const ol = asI64(origLe.call([i32Val(65520), i32Val(16)]));
  assert.equal(cl, 96n);
  assert.equal(ol, 1500n);
  assert.equal(asI32(capOk.call([i32Val(Number(cl)), i32Val(Number(ol)), i32Val(Number(snapVal))])), 1);

  // PCAPng SHB at offset 65508, len 28 -> 65536
  const shb = Buffer.from("0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000", "hex");
  isShb.mem!.set(shb, 65508);
  blkLen.mem!.set(shb, 65508);
  assert.equal(asI32(isShb.call([i32Val(65508), i32Val(28)])), 1);
  assert.equal(asI32(blkLen.call([i32Val(65508), i32Val(28)])), 28);
  assert.equal(asI32(blkLen.call([i32Val(65509), i32Val(28)])), -1);
});

test("Stdlib Area (pcap): all 10 native buffer specs evaluate cleanly under spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-pcap-speceval-"));
  try {
    const bufRoutines: Array<[string, string, number, number | string]> = [
      ["is_nano_magic", "nano", 23, 0],
      ["is_pcapng_shb", "valid", 27, 0],
      ["magic_kind", "kind", 23, 0],
      ["snaplen_le", "snaplen", 23, "0xffffffffffffffff"],
      ["version_major_le", "ver", 23, "0xffffffffffffffff"],
      ["version_minor_le", "ver", 23, "0xffffffffffffffff"],
      ["linktype_le", "linktype", 23, "0xffffffffffffffff"],
      ["pkt_caplen_le", "caplen", 15, "0xffffffffffffffff"],
      ["pkt_origlen_le", "origlen", 15, "0xffffffffffffffff"],
      ["pcapng_block_len_le", "blen", 11, "0xffffffffffffffff"],
    ];
    for (const [name, retName, shortLen, exp] of bufRoutines) {
      const dir = join(PCAP_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cPath = join(tmp, `${name}.contract.json`);
      const casesPath = join(tmp, `${name}.cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(
        casesPath,
        JSON.stringify({
          cases: [
            { name: "empty_0b", inputs: { buf_hex: "", len: 0 }, expected: { [retName]: exp } },
            { name: "short", inputs: { buf_hex: "00".repeat(shortLen), len: shortLen }, expected: { [retName]: exp } },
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

test("Stdlib Area (pcap): all 12 routines (36/36 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-pcap-z3-"));
  try {
    const entries = readdirSync(PCAP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(PCAP_DIR, entry);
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
