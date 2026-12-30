import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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
  instantiateModule,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const DNS_BUNDLES: readonly string[] = [
  "catalog/dns/compression_ptr_off@0.0.0",
  "catalog/dns/label_count@0.0.0",
  "catalog/dns/label_valid@0.0.0",
  "catalog/dns/name_eq_ci@0.0.0",
  "catalog/dns/name_valid@0.0.0",
  "catalog/dns/wire_name_len@0.0.0",
  "catalog/dns/is_response@0.0.0",
  "catalog/dns/opcode_of@0.0.0",
  "catalog/dns/rcode_of@0.0.0",
  "catalog/dns/is_truncated@0.0.0",
  "catalog/dns/qtype_kind@0.0.0",
  "catalog/dns/qclass_valid@0.0.0",
  "catalog/dns/hdr_id_be@0.0.0",
  "catalog/dns/hdr_flags_be@0.0.0",
  "catalog/dns/hdr_qdcount_be@0.0.0",
  "catalog/dns/hdr_ancount_be@0.0.0",
  "catalog/dns/is_std_query_pkt@0.0.0",
  "catalog/dns/is_nxdomain_resp@0.0.0",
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

function callInt(arch: ArchKind, relBundle: string, exportName: string, arg: number): number {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const res = callExport(inst.instance, exportName, [i32Val(arg | 0)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const regName = arch === "arm64" ? "x0" : "rdi";
  const reply = runGuest({
    code,
    stdin: new Uint8Array(64),
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs: { [regName]: "0x" + (arg >>> 0).toString(16) },
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function callBuf(arch: ArchKind, relBundle: string, exportName: string, bufHex: string): number {
  const buf = Uint8Array.from(Buffer.from(bufHex, "hex"));
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(buf, 16);
    const res = callExport(inst.instance, exportName, [i32Val(16), i32Val(buf.length)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const regs: Record<string, string> =
    arch === "arm64"
      ? { x0: "input+0x0", x1: "0x" + buf.length.toString(16) }
      : { rdi: "input+0x0", rsi: "0x" + buf.length.toString(16) };
  const reply = runGuest({
    code,
    stdin: buf,
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function callTwoBuf(arch: ArchKind, relBundle: string, exportName: string, aHex: string, bHex: string): number {
  const a = Uint8Array.from(Buffer.from(aHex, "hex"));
  const b = Uint8Array.from(Buffer.from(bHex, "hex"));
  assert.equal(a.length, b.length);
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(a, 16);
    mem.bytes.set(b, 128);
    const res = callExport(inst.instance, exportName, [i32Val(16), i32Val(128), i32Val(a.length)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const combined = new Uint8Array(a.length + b.length);
  combined.set(a, 0);
  combined.set(b, a.length);
  const regs: Record<string, string> =
    arch === "arm64"
      ? { x0: "input+0x0", x1: "input+0x" + a.length.toString(16), x2: "0x" + a.length.toString(16) }
      : { rdi: "input+0x0", rsi: "input+0x" + a.length.toString(16), rdx: "0x" + a.length.toString(16) };
  const reply = runGuest({
    code,
    stdin: combined,
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

test("Area 9 dns catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(DNS_BUNDLES.length, 18);
  for (const rel of DNS_BUNDLES) {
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

test("Area 9 dns RFC 1035 DNS message & name cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "catalog/dns/is_response@0.0.0", "is_response", 0x8180), 1);
    assert.equal(callInt(arch, "catalog/dns/opcode_of@0.0.0", "opcode_of", 0xa800), 5);
    assert.equal(callInt(arch, "catalog/dns/rcode_of@0.0.0", "rcode_of", 0x8183), 3);
    assert.equal(callInt(arch, "catalog/dns/is_truncated@0.0.0", "is_truncated", 0x8380), 1);
    assert.equal(callInt(arch, "catalog/dns/qtype_kind@0.0.0", "qtype_kind", 28), 8);
    assert.equal(callInt(arch, "catalog/dns/qclass_valid@0.0.0", "qclass_valid", 1), 1);

    assert.equal(callBuf(arch, "catalog/dns/compression_ptr_off@0.0.0", "compression_ptr_off", "c00c"), 12);
    assert.equal(callBuf(arch, "catalog/dns/label_count@0.0.0", "label_count", "7777772e6578616d706c652e636f6d2e"), 3);
    assert.equal(callBuf(arch, "catalog/dns/label_valid@0.0.0", "label_valid", "6170692d7632"), 1);
    assert.equal(callTwoBuf(arch, "catalog/dns/name_eq_ci@0.0.0", "name_eq_ci", "4578616d706c652e434f4d", "6578616d706c652e636f6d"), 1);
    assert.equal(callBuf(arch, "catalog/dns/name_valid@0.0.0", "name_valid", "6578616d706c652e636f6d2e"), 1);
    assert.equal(callBuf(arch, "catalog/dns/wire_name_len@0.0.0", "wire_name_len", "03777777076578616d706c6503636f6d0000010001"), 17);

    assert.equal(callBuf(arch, "catalog/dns/hdr_id_be@0.0.0", "hdr_id_be", "123401000001000000000000"), 4660);
    assert.equal(callBuf(arch, "catalog/dns/hdr_flags_be@0.0.0", "hdr_flags_be", "123481800001000100000000"), 33152);
    assert.equal(callBuf(arch, "catalog/dns/hdr_qdcount_be@0.0.0", "hdr_qdcount_be", "123401000005000000000000"), 5);
    assert.equal(callBuf(arch, "catalog/dns/hdr_ancount_be@0.0.0", "hdr_ancount_be", "123481800001000200000000"), 2);
    assert.equal(callBuf(arch, "catalog/dns/is_std_query_pkt@0.0.0", "is_std_query_pkt", "123401000001000000000000"), 1);
    assert.equal(callBuf(arch, "catalog/dns/is_nxdomain_resp@0.0.0", "is_nxdomain_resp", "123481830001000000010000"), 1);
  }
});

test("Area 9 dns: all 18 routines (54/54 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-dns-z3-"));
  try {
    for (const rel of DNS_BUNDLES) {
      const name = rel.split("/")[2]!.replace("@0.0.0", "");
      const dir = join(ROOT, rel);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        ) as { verdict: string };
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const wArgs = [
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
      ];
      const wHints = join(dir, "wasm32", "proof.json");
      if (existsSync(wHints)) wArgs.push("--hints", wHints);
      const outW = JSON.parse(execFileSync("node", wArgs, { cwd: ROOT, encoding: "utf8" })) as { verdict: string };
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
