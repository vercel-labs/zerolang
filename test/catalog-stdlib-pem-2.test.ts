import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");

const PEM2_BUNDLES = [
  "b64_char_count",
  "end_label_end_off",
  "is_b64_data_char",
  "is_b64_pad_char",
  "is_cert_label",
  "is_dash_five",
  "is_dek_info_hdr",
  "is_pem_ws",
  "is_privkey_label",
  "is_proc_type_hdr",
  "is_pubkey_label",
  "pem_line_len",
] as const;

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
    if (reply.error === "" && reply.run.outcome === "returned") cachedX64Available = true;
    else if (isHostUnavailable(reply.error)) cachedX64Available = false;
    else assert.fail(`unexpected x86-64 probe error: ${reply.error}: ${reply.detail}`);
  }
  return cachedX64Available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];
}

function loadCode(name: string, arch: ArchKind): Uint8Array {
  const subdir = arch === "x64" ? "x86_64" : arch;
  const relHex = `catalog/pem/${name}@0.0.0/${subdir}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
}

function callInt(arch: ArchKind, name: string, arg: number): number {
  const code = loadCode(name, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const res = callExport(inst.instance, name, [i32Val(arg | 0)]);
    assert.equal(res.status, "returned");
    const v = res.values[0]!;
    assert.equal(v.tag, VAL_I32);
    return v.a | 0;
  }
  const argReg = arch === "arm64" ? "x0" : "rdi";
  const reply = runGuest({
    code,
    stdin: new Uint8Array(0),
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "x64" ? "linux-x86_64" : "linux-aarch64",
    regs: { [argReg]: "0x" + BigInt.asUintN(64, BigInt(arg)).toString(16) },
  });
  assert.equal(reply.error, "");
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function callBuf(arch: ArchKind, name: string, text: string): number {
  const code = loadCode(name, arch);
  const bytes = new TextEncoder().encode(text);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    const off = 64;
    mem.bytes.set(bytes, off);
    const res = callExport(inst.instance, name, [i32Val(off), i32Val(bytes.length)]);
    assert.equal(res.status, "returned");
    const v = res.values[0]!;
    assert.equal(v.tag, VAL_I32);
    return v.a | 0;
  }
  const pReg = arch === "arm64" ? "x0" : "rdi";
  const lReg = arch === "arm64" ? "x1" : "rsi";
  const reply = runGuest({
    code,
    stdin: bytes,
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "x64" ? "linux-x86_64" : "linux-aarch64",
    regs: { [pReg]: "input+0x0", [lReg]: "0x" + BigInt(bytes.length).toString(16) },
  });
  assert.equal(reply.error, "");
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("pem-2 catalog validation: all 22 catalog/pem bundles validate in v3 layout and pass qualifyCatalog", () => {
  const dirs = readdirSync(join("catalog", "pem")).sort();
  assert.equal(dirs.length, 22, `expected 22 catalog/pem bundles, got ${dirs.length}`);
  for (const d of dirs) {
    const dir = join("catalog", "pem", d);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  }
  for (const name of PEM2_BUNDLES) {
    const dir = join("catalog", "pem", `${name}@0.0.0`);
    assert.equal(existsSync(join(dir, "spec.json")), true, `${dir}/spec.json missing`);
    assert.equal(existsSync(join(dir, "wasm32", "spec.json")), true, `${dir}/wasm32/spec.json missing`);
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
});

test("pem-2 RFC 7468 depth routines cross-arch execution parity", () => {
  for (const arch of activeArches()) {
    assert.equal(callInt(arch, "is_b64_data_char", 0x41), 1);
    assert.equal(callInt(arch, "is_b64_data_char", 0x2b), 1);
    assert.equal(callInt(arch, "is_b64_data_char", 0x3d), 0);
    assert.equal(callInt(arch, "is_b64_pad_char", 0x3d), 1);
    assert.equal(callInt(arch, "is_b64_pad_char", 0x41), 0);
    assert.equal(callInt(arch, "is_pem_ws", 0x0a), 1);
    assert.equal(callInt(arch, "is_pem_ws", 0x41), 0);
    assert.equal(callBuf(arch, "is_dash_five", "-----BEGIN"), 1);
    assert.equal(callBuf(arch, "is_dash_five", "----X"), 0);
    assert.equal(callBuf(arch, "is_cert_label", "CERTIFICATE"), 1);
    assert.equal(callBuf(arch, "is_cert_label", "PUBLIC KEY"), 0);
    assert.equal(callBuf(arch, "is_pubkey_label", "PUBLIC KEY"), 1);
    assert.equal(callBuf(arch, "is_privkey_label", "PRIVATE KEY"), 1);
    assert.equal(callBuf(arch, "is_proc_type_hdr", "Proc-Type: 4,ENCRYPTED"), 1);
    assert.equal(callBuf(arch, "is_dek_info_hdr", "DEK-Info: AES-128-CBC"), 1);
    assert.equal(callBuf(arch, "b64_char_count", "YWJj=\r\nZA=="), 9);
    assert.equal(callBuf(arch, "pem_line_len", "YWJj\r\nZA=="), 4);
    assert.equal(callBuf(arch, "end_label_end_off", "-----END CERTIFICATE-----"), 20);
    assert.equal(callBuf(arch, "end_label_end_off", "-----END -----"), -1);
  }
});

test("pem-2: all 12 extra routines (36/36 arch obligations) prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  let proved = 0;
  for (const name of PEM2_BUNDLES) {
    const dir = join("catalog", "pem", `${name}@0.0.0`);
    for (const [arch, target] of [
      ["x86_64", "linux-x86_64"],
      ["arm64", "linux-aarch64"],
    ] as const) {
      const out = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            target,
            "--dir",
            join(dir, arch),
            "--solver",
            "z3",
            "--timeout-ms",
            "60000",
            "--json",
          ],
          { encoding: "utf8" },
        ),
      );
      assert.equal(out.verdict, "PROVED", `pem/${name}/${arch} expected PROVED, got ${out.verdict}`);
      proved++;
    }

    const wOut = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "wasm32",
          "--dir",
          join(dir, "wasm32"),
          "--func",
          name,
          "--solver",
          "z3",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(wOut.verdict, "PROVED", `pem/${name}/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }
  assert.equal(proved, 36);
});
