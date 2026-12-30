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
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const COAP_DIR = join(ROOT, "catalog", "coap");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(COAP_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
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

test("Stdlib Area (coap): all bundles validate in v3 layout (x86_64, arm64, wasm32), have 0 IR shadow diffs, and pass qualifyCatalog", () => {
  const entries = readdirSync(COAP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.ok(entries.length >= 12, "expected at least 12 catalog/coap bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(COAP_DIR, entry);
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

  const qual = qualifyCatalog(COAP_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/coap bundles must qualify cleanly");
});

test("Stdlib Area (coap): composed RFC 7252 CoAP packet framing pipeline and full 64 KiB wasm32 bounds", () => {
  const verOf = loadWasm("version_of");
  const typeOf = loadWasm("type_of");
  const tklOf = loadWasm("tkl_of");
  const hdrLen = loadWasm("hdr_len");
  const codeOf = loadWasm("code_of");
  const msgIdOf = loadWasm("msg_id_of");
  const codeClass = loadWasm("code_class");
  const codeDetail = loadWasm("code_detail");
  const codePack = loadWasm("code_pack");
  const isReq = loadWasm("is_request_code");
  const isResp = loadWasm("is_response_code");
  const isMarker = loadWasm("is_payload_marker");

  // ACK (type=2), v1, TKL=4 -> b0=0x64; code=2.05 Content (0x45); mid=0xbeef; 4B token + 0xff payload marker + "ok"
  const pkt = Buffer.from([0x64, 0x45, 0xbe, 0xef, 0xaa, 0xbb, 0xcc, 0xdd, 0xff, 0x6f, 0x6b]);
  const off = 65536 - pkt.length;
  for (const m of [hdrLen, codeOf, msgIdOf]) m.mem!.set(pkt, off);

  assert.equal(asI32(verOf.call([i32Val(pkt[0]!)])), 1);
  assert.equal(asI32(typeOf.call([i32Val(pkt[0]!)])), 2); // ACK
  assert.equal(asI32(tklOf.call([i32Val(pkt[0]!)])), 4);
  const hl = asI32(hdrLen.call([i32Val(off), i32Val(pkt.length)]));
  assert.equal(hl, 8);
  const code = asI32(codeOf.call([i32Val(off), i32Val(pkt.length)]));
  assert.equal(code, 0x45);
  assert.equal(asI32(msgIdOf.call([i32Val(off), i32Val(pkt.length)])), 0xbeef);
  const cls = asI32(codeClass.call([i32Val(code)]));
  const det = asI32(codeDetail.call([i32Val(code)]));
  assert.equal(cls, 2);
  assert.equal(det, 5);
  assert.equal(asI32(codePack.call([i32Val(cls), i32Val(det)])), code);
  assert.equal(asI32(isReq.call([i32Val(code)])), 0);
  assert.equal(asI32(isResp.call([i32Val(code)])), 1);
  assert.equal(asI32(isMarker.call([i32Val(pkt[hl]!)])), 1);

  // OOB at offset off+1 fails closed
  assert.equal(asI32(hdrLen.call([i32Val(off + 1), i32Val(pkt.length)])), -1);
  assert.equal(asI32(codeOf.call([i32Val(65533), i32Val(4)])), -1);
  assert.equal(asI32(msgIdOf.call([i32Val(65533), i32Val(4)])), -1);
});

test("Stdlib Area (coap): all 3 native buffer specs evaluate cleanly under spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-coap-speceval-"));
  try {
    const bufRoutines: Array<[string, string]> = [
      ["hdr_len", "hlen"],
      ["msg_id_of", "mid"],
      ["code_of", "code"],
    ];
    for (const [name, retName] of bufRoutines) {
      const dir = join(COAP_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cPath = join(tmp, `${name}.contract.json`);
      const casesPath = join(tmp, `${name}.cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(
        casesPath,
        JSON.stringify({
          cases: [
            { name: "empty_0b", inputs: { buf_hex: "", len: 0 }, expected: { [retName]: "0xffffffffffffffff" } },
            { name: "short_3b", inputs: { buf_hex: "400112", len: 3 }, expected: { [retName]: "0xffffffffffffffff" } },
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

test("Stdlib Area (coap): all 12 routines (36/36 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-coap-z3-"));
  try {
    const entries = readdirSync(COAP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(COAP_DIR, entry);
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
