import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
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
const SIP_DIR = join(ROOT, "catalog", "sip");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(SIP_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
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

test("Stdlib Area (sip): all 12 bundles validate in v3 layout (x86_64, arm64, wasm32), have 0 IR shadow diffs, and pass qualifyCatalog", () => {
  const entries = readdirSync(SIP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 12, "expected 12 catalog/sip bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(SIP_DIR, entry);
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

  const qual = qualifyCatalog(SIP_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/sip bundles must qualify cleanly");
});

test("Stdlib Area (sip): composed RFC 3261 SIP / RFC 7826 RTSP request + status-line pipeline and full 64 KiB wasm32 bounds", () => {
  const methodK = loadWasm("method_kind");
  const sipUri = loadWasm("is_sip_uri");
  const sipsUri = loadWasm("is_sips_uri");
  const sipVer = loadWasm("is_sip_version");
  const rtspVer = loadWasm("is_rtsp_version");
  const parseCode = loadWasm("status_code_parse");
  const cls = loadWasm("status_class");
  const isProv = loadWasm("is_provisional");
  const isSucc = loadWasm("is_success");
  const isRedir = loadWasm("is_redirect");
  const isCliErr = loadWasm("is_client_err");
  const isGlob = loadWasm("is_global_failure");

  // Place a full SIP INVITE request line at the top of 64 KiB linear memory
  const reqLine = Buffer.from("INVITE SIPS:bob@biloxi.com SIP/2.0\r\n");
  const reqOff = 65536 - reqLine.length;
  methodK.mem!.set(reqLine, reqOff);
  sipUri.mem!.set(reqLine, reqOff);
  sipsUri.mem!.set(reqLine, reqOff);
  sipVer.mem!.set(reqLine, reqOff);

  assert.equal(asI32(methodK.call([i32Val(reqOff), i32Val(reqLine.length)])), 1); // INVITE
  assert.equal(asI32(sipUri.call([i32Val(reqOff + 7), i32Val(19)])), 1);
  assert.equal(asI32(sipsUri.call([i32Val(reqOff + 7), i32Val(19)])), 1);
  assert.equal(asI32(sipVer.call([i32Val(reqOff + 27), i32Val(9)])), 1);
  // OOB at offset reqOff+1 fails closed
  assert.equal(asI32(sipVer.call([i32Val(reqOff + 28), i32Val(9)])), 0);

  // Parse SIP/2.0 603 Decline and RTSP/2.0 200 OK status lines at high offsets
  const resp = Buffer.from("RTSP/2.0 200 OK\r\nSIP/2.0 603 Decline\r\n");
  const respOff = 65536 - resp.length;
  rtspVer.mem!.set(resp, respOff);
  parseCode.mem!.set(resp, respOff);

  assert.equal(asI32(rtspVer.call([i32Val(respOff), i32Val(17)])), 1);
  const c200 = asI32(parseCode.call([i32Val(respOff + 9), i32Val(8)]));
  assert.equal(c200, 200);
  assert.equal(asI32(cls.call([i32Val(c200)])), 2);
  assert.equal(asI32(isSucc.call([i32Val(c200)])), 1);
  assert.equal(asI32(isProv.call([i32Val(180)])), 1);
  assert.equal(asI32(isRedir.call([i32Val(302)])), 1);
  assert.equal(asI32(isCliErr.call([i32Val(486)])), 1);

  const c603 = asI32(parseCode.call([i32Val(respOff + 25), i32Val(13)]));
  assert.equal(c603, 603);
  assert.equal(asI32(cls.call([i32Val(c603)])), 6);
  assert.equal(asI32(isGlob.call([i32Val(c603)])), 1);
  // OOB fails closed
  assert.equal(asI32(parseCode.call([i32Val(65534), i32Val(3)])), -1);
});

test("Stdlib Area (sip): all native buffer specs evaluate cleanly under spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-sip-speceval-"));
  try {
    const bufRoutines: Array<[string, string, number, number | string]> = [
      ["is_rtsp_version", "valid", 7, 0],
      ["is_sip_version", "valid", 6, 0],
      ["is_sip_uri", "valid", 3, 0],
      ["is_sips_uri", "valid", 4, 0],
      ["status_code_parse", "code", 2, "0xffffffffffffffff"],
    ];
    for (const [name, retName, shortLen, exp] of bufRoutines) {
      const dir = join(SIP_DIR, `${name}@0.0.0`);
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

test("Stdlib Area (sip): all 34 sealed Z3 obligations prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-sip-z3-"));
  let proved = 0;
  try {
    const entries = readdirSync(SIP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(SIP_DIR, entry);
      if (existsSync(join(dir, "spec.json"))) {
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
          proved++;
        }
      }
      if (existsSync(join(dir, "wasm32", "spec.json"))) {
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
        proved++;
      }
    }
    assert.equal(proved, 34, "expected 34 live Z3 proofs across catalog/sip");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
