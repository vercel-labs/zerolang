import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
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
const URL_DIR = join(ROOT, "catalog", "url");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(URL_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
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

test("Stdlib Area 13 (url): all 28 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  const entries = readdirSync(URL_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 28, "expected 28 catalog/url bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(URL_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(URL_DIR);
  assert.equal(qual.unqualified, 0, "all 28 catalog/url bundles must qualify cleanly");
});

test("Stdlib Area 13 (url): composed RFC 3986 URI parse + percent/query decode pipeline and full 64 KiB wasm32 bounds", () => {
  const schemeLen = loadWasm("scheme_len");
  const defPort = loadWasm("default_port");
  const userEnd = loadWasm("userinfo_end_off");
  const hostEnd = loadWasm("host_end");
  const portParse = loadWasm("port_parse");
  const pathEnd = loadWasm("path_end");
  const queryEnd = loadWasm("query_end");
  const qPairLen = loadWasm("query_pair_len");
  const qSplitEq = loadWasm("query_split_eq");
  const fragOff = loadWasm("fragment_start_off");
  const pctDec = loadWasm("percent_decode");
  const qryDec = loadWasm("query_decode");

  // Place full RFC 3986 URL right at top of 64 KiB linear memory (ending at byte 65536)
  const url = Buffer.from("HTTPS://u:p@[::1]:8443/a%20b?msg=hi+there%21&k=v#top");
  const off = 65536 - url.length;
  for (const m of [schemeLen, defPort, userEnd, hostEnd, portParse, pathEnd, queryEnd, qPairLen, qSplitEq, fragOff]) {
    m.mem!.set(url, off);
  }

  const sl = asI32(schemeLen.call([i32Val(off), i32Val(url.length)]));
  assert.equal(sl, 5); // HTTPS
  assert.equal(asI32(defPort.call([i32Val(off), i32Val(sl)])), 443);

  const authOff = off + sl + 3; // after "://"
  const authLen = url.length - (sl + 3);
  const atOff = asI32(userEnd.call([i32Val(authOff), i32Val(authLen)]));
  assert.equal(atOff, 3); // "u:p"

  const hOff = authOff + atOff + 1;
  const hLen = authLen - (atOff + 1);
  const hEnd = asI32(hostEnd.call([i32Val(hOff), i32Val(hLen)]));
  assert.equal(hEnd, 5); // "[::1]"

  const pOff = hOff + hEnd + 1; // after ":"
  assert.equal(asI32(portParse.call([i32Val(pOff), i32Val(4)])), 8443);

  const pathOff = pOff + 4;
  const pathRem = 65536 - pathOff;
  const pe = asI32(pathEnd.call([i32Val(pathOff), i32Val(pathRem)]));
  assert.equal(pe, 6); // "/a%20b"

  const qOff = pathOff + pe + 1; // after "?"
  const qRem = 65536 - qOff;
  const qe = asI32(queryEnd.call([i32Val(qOff), i32Val(qRem)]));
  assert.equal(qe, 19); // "msg=hi+there%21&k=v"
  const pl = asI32(qPairLen.call([i32Val(qOff), i32Val(qe)]));
  assert.equal(pl, 15); // "msg=hi+there%21"
  const eqOff = asI32(qSplitEq.call([i32Val(qOff), i32Val(pl)]));
  assert.equal(eqOff, 3); // "msg"
  assert.equal(asI32(fragOff.call([i32Val(off), i32Val(url.length)])), url.indexOf("#"));

  // Decode path "/a%20b" -> "/a b" and query value "hi+there%21" -> "hi there!" at high offsets
  pctDec.mem!.set(url.subarray(pathOff - off, pathOff - off + pe), 65530);
  const pn = asI32(pctDec.call([i32Val(65500), i32Val(65530), i32Val(pe)]));
  assert.equal(pn, 4);
  assert.equal(Buffer.from(pctDec.mem!.subarray(65500, 65504)).toString("utf8"), "/a b");

  const valSlice = url.subarray(qOff - off + eqOff + 1, qOff - off + pl);
  qryDec.mem!.set(valSlice, 65536 - valSlice.length);
  const qn = asI32(qryDec.call([i32Val(65400), i32Val(65536 - valSlice.length), i32Val(valSlice.length)]));
  assert.equal(qn, 9);
  assert.equal(Buffer.from(qryDec.mem!.subarray(65400, 65409)).toString("utf8"), "hi there!");

  // OOB at 65536 + 1 fails closed across scanners and decoders
  assert.equal(asI32(schemeLen.call([i32Val(off + 1), i32Val(url.length)])), -1);
  assert.equal(asI32(pctDec.call([i32Val(65531), i32Val(65530), i32Val(6)])), -1);
  assert.equal(asI32(qryDec.call([i32Val(65531), i32Val(65530), i32Val(6)])), -1);
});

test("Stdlib Area 13 (url): default_port native spec evaluates cleanly under spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-url-speceval-"));
  try {
    const dir = join(URL_DIR, "default_port@0.0.0");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const cPath = join(tmp, "default_port.contract.json");
    const casesPath = join(tmp, "default_port.cases.json");
    writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [
          { name: "empty_0b", inputs: { scheme_hex: "", len: 0 }, expected: { port: 0 } },
          { name: "short_1b", inputs: { scheme_hex: "77", len: 1 }, expected: { port: 0 } },
          { name: "ws_2b", inputs: { scheme_hex: "5753", len: 2 }, expected: { port: 80 } },
          { name: "https_5b", inputs: { scheme_hex: "4854545053", len: 5 }, expected: { port: 443 } },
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
    assert.equal(ev.ok, true, "default_port spec-eval failed");
    assert.equal(ev.failed, 0, "default_port spec-eval had failures");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area 13 (url): 5 straight-line routines (15/15 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-url-z3-"));
  try {
    const names = ["is_gen_delim", "is_sub_delim", "is_reserved", "is_unreserved", "default_port"];
    for (const name of names) {
      const dir = join(URL_DIR, `${name}@0.0.0`);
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
