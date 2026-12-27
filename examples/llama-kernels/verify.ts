import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { createConcreteState, evalX64Ir } from "../../src/verify/eval-x64-ir.ts";
import { liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { emitX64DiffCheckSmt2, type X64DiffConcreteState } from "../../src/experimental/prove/smt-x64.ts";
import { runSmt2 } from "../../src/experimental/prove/solver.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, "..", "..");

function runZero(args: string[]): { status: number; stdout: string; stderr: string } {
  const bin = process.env["ZERO_BIN"];
  const cmd = bin !== undefined && bin.length > 0 ? bin : process.execPath;
  const fullArgs = bin !== undefined && bin.length > 0 ? args : [join(REPO_ROOT, "src/cli.ts"), ...args];
  try {
    const stdout = execFileSync(cmd, fullArgs, { encoding: "utf8", cwd: REPO_ROOT });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    const e = err as { status?: number; stdout?: string | Buffer; stderr?: string | Buffer };
    return {
      status: typeof e.status === "number" ? e.status : 1,
      stdout: typeof e.stdout === "string" ? e.stdout : e.stdout !== undefined ? e.stdout.toString("utf8") : "",
      stderr: typeof e.stderr === "string" ? e.stderr : e.stderr !== undefined ? e.stderr.toString("utf8") : "",
    };
  }
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function toDiffState(st: ReturnType<typeof createConcreteState>): X64DiffConcreteState {
  const regs = new Map<string, { lo: number; hi: number }>();
  const names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"] as const;
  for (let i = 0; i < names.length; i++) {
    const w = st.regs[i]!;
    regs.set(names[i]!, { lo: w.lo, hi: w.hi });
  }
  return {
    regs,
    ymm: new Uint32Array(st.ymm),
    zmm: new Uint32Array(st.zmm!),
    k: st.k!.map((w) => ({ lo: w.lo, hi: w.hi })),
    cf: st.flags.cf,
    zf: st.flags.zf,
    sf: st.flags.sf,
    of: st.flags.of,
    mem: new Uint8Array(st.mem),
    memBase: { lo: st.memBase.lo, hi: st.memBase.hi },
  };
}

const KERNELS = [
  {
    name: "Q4_0 repack16x2",
    hex: join(HERE, "kernels/q4_0_repack16x2_avx512vnni.hex"),
    contract: join(HERE, "kernels/q4_0_repack16x2_avx512vnni.contract.json"),
    expectedBytes: 517,
    expectedSha256: "9bbb150fff458fbf0128999bc398b7e36efb3c116bf6192ac06f5dd8891482f2",
  },
  {
    name: "Q8_0 repack16x2",
    hex: join(HERE, "kernels/q8_0_repack16x2_avx512vnni.hex"),
    contract: join(HERE, "kernels/q8_0_repack16x2_avx512vnni.contract.json"),
    expectedBytes: 434,
    expectedSha256: "22326ed0a263886bbfbcc4faf737c67afbec74683861514a14e4f6da538f78c8",
  },
] as const;

for (const k of KERNELS) {
  const parsed = parseHexInput(readFileSync(k.hex, "utf8"));
  assert.equal(parsed.ok, true, `${k.name}: failed to parse hex`);
  assert.equal(parsed.bytes.length, k.expectedBytes, `${k.name}: byte count mismatch`);
  const digest = createHash("sha256").update(Uint8Array.from(parsed.bytes)).digest("hex");
  assert.equal(digest, k.expectedSha256, `${k.name}: sha256 mismatch`);

  const ver = runZero([
    "verify-leaf",
    "--profile",
    "zerolang-kernel-avx512-v1+vnni",
    "--file",
    k.hex,
    "--contract",
    k.contract,
    "--json",
  ]);
  assert.equal(ver.status, 0, `${k.name}: verify-leaf failed:\n${ver.stdout}\n${ver.stderr}`);
  const verJson = JSON.parse(ver.stdout) as { ok: boolean };
  assert.equal(verJson.ok, true, `${k.name}: verify-leaf ok !== true`);

  const fmt = runZero(["fmt", "--file", k.hex, "--check"]);
  assert.equal(fmt.status, 0, `${k.name}: fmt --check failed:\n${fmt.stdout}\n${fmt.stderr}`);

  const lint = runZero(["lint", "--file", k.hex]);
  assert.equal(lint.status, 0, `${k.name}: lint failed:\n${lint.stdout}\n${lint.stderr}`);

  console.log(`PASS verify/fmt/lint: ${k.name} (${k.expectedBytes} B, sha256:${digest.slice(0, 16)}...)`);
}

// Tier-2 Z3 SMT fragment proof on the exact nibble-unpack + vpdpbusd sequence extracted from the Q4_0 kernel
const z3Available = hasZ3();
if (process.env["ZERO_REQUIRE_Z3"] === "1" && !z3Available) {
  throw new Error("ZERO_REQUIRE_Z3=1 set but z3 is not installed on PATH");
}

if (z3Available) {
  // Exact 4-instruction sequence from q4_0_repack16x2_avx512vnni.hex:
  // vpsrlw zmm8, zmm7, 4; vpandd zmm7, zmm7, zmm2; vpandd zmm8, zmm8, zmm2; vpdpbusd zmm3, zmm7, zmm5; vpdpbusd zmm3, zmm8, zmm6
  const fragHex = [
    "62 f1 3d 48 71 d7 04",
    "62 f1 45 48 db fa",
    "62 71 3d 48 db c2",
    "62 f2 45 48 50 dd",
    "62 f2 3d 48 50 de",
  ];
  // Confirm each instruction byte sequence appears verbatim in q4_0_repack16x2_avx512vnni.hex
  const q4Raw = parseHexInput(readFileSync(KERNELS[0].hex, "utf8"));
  assert.equal(q4Raw.ok, true);
  const q4HexStr = Buffer.from(q4Raw.bytes).toString("hex");
  for (const h of fragHex) {
    assert.ok(q4HexStr.includes(h.replace(/\s+/g, "")), `fragment ${h} missing from Q4_0 kernel`);
  }

  // Also confirm exact vpdpbusd instruction from q8_0_repack16x2_avx512vnni.hex
  const q8Raw = parseHexInput(readFileSync(KERNELS[1].hex, "utf8"));
  assert.equal(q8Raw.ok, true);
  const q8HexStr = Buffer.from(q8Raw.bytes).toString("hex");
  const q8Dpbusd = "62 f2 45 48 50 dd"; // vpdpbusd zmm3, zmm7, zmm5
  assert.ok(q8HexStr.includes(q8Dpbusd.replace(/\s+/g, "")), "vpdpbusd fragment missing from Q8_0 kernel");

  const stIn = createConcreteState();
  const zmm = stIn.zmm!;
  for (let lane = 0; lane < 16; lane++) {
    zmm[2 * 16 + lane] = 0x0f0f0f0f; // mask0f
    zmm[3 * 16 + lane] = 0xffffff00; // -256 bias accumulator
    zmm[4 * 16 + lane] = 0x01010101; // y_q8 (+1,+1,+1,+1)
    zmm[5 * 16 + lane] = 0x02020202; // y_lo (+2,+2,+2,+2)
    zmm[6 * 16 + lane] = 0xfdfdfdfd; // y_hi (-3,-3,-3,-3)
    zmm[7 * 16 + lane] = 0xa3a3a3a3; // packed nibbles: lo=3, hi=10
  }

  let cur = stIn;
  for (const h of fragHex) {
    const p = parseHexInput(h);
    assert.equal(p.ok, true);
    const dec = decodeLeaf(p.bytes);
    assert.equal(dec.ok, true);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    const ev = evalX64Ir(lifted.lifted[0]!, cur);
    assert.equal(ev.ok, true);
    const smt = emitX64DiffCheckSmt2(p.bytes, toDiffState(cur), toDiffState(ev.state));
    assert.equal(smt.ok, true, smt.ok ? "" : smt.message);
    if (!smt.ok) throw new Error(smt.message);
    const feas = runSmt2("z3", smt.feasibleSmt2, 15_000);
    assert.equal(feas.status, "sat", `Z3 feasibility failed on ${h}: ${feas.status}`);
    const mis = runSmt2("z3", smt.mismatchSmt2, 15_000);
    assert.equal(mis.status, "unsat", `Z3 proof failed on ${h}: ${mis.status}`);
    cur = ev.state;
  }
  // Exact result check: -256 + 4*(3*2) + 4*(10*-3) = -256 + 24 - 120 = -352 (0xfffffea0)
  for (let lane = 0; lane < 16; lane++) {
    assert.equal(cur.zmm![3 * 16 + lane], 0xfffffea0 >>> 0);
  }

  // Negative mutation control: perturbing one output lane must be refuted (SAT) by Z3
  const lastParsed = parseHexInput(fragHex[fragHex.length - 1]!);
  assert.equal(lastParsed.ok, true);
  const badOut = toDiffState(cur);
  badOut.zmm![3 * 16] = (badOut.zmm![3 * 16]! + 1) >>> 0;
  let preLast = stIn;
  for (let i = 0; i < fragHex.length - 1; i++) {
    const p = parseHexInput(fragHex[i]!);
    assert.equal(p.ok, true);
    const d = decodeLeaf(p.bytes);
    assert.equal(d.ok, true);
    const l = liftAndCheckX64(d.insns);
    assert.equal(l.ok, true);
    const e = evalX64Ir(l.lifted[0]!, preLast);
    assert.equal(e.ok, true);
    preLast = e.state;
  }
  const badSmt = emitX64DiffCheckSmt2(lastParsed.bytes, toDiffState(preLast), badOut);
  assert.equal(badSmt.ok, true);
  if (!badSmt.ok) throw new Error(badSmt.message);
  const badRes = runSmt2("z3", badSmt.mismatchSmt2, 15_000);
  assert.equal(badRes.status, "sat", "Z3 must refute mutated vpdpbusd output");

  console.log("PASS Z3 SMT fragment proof + negative mutation refutation");
} else {
  console.log("SKIP Z3 SMT fragment proof (z3 not on PATH; set ZERO_REQUIRE_Z3=1 to fail closed)");
}

// Security regression checks for bench.sh workdir ownership, mode, symlink, and pinned-commit validation
{
  const benchSh = join(HERE, "bench.sh");
  const rootTmp = mkdtempSync(join(tmpdir(), "zl-llama-sec-"));
  try {
    // 1. Private 0700 user-owned directory passes
    const goodDir = join(rootTmp, "good");
    mkdirSync(goodDir, { mode: 0o700 });
    chmodSync(goodDir, 0o700);
    const okRes = spawnSync("bash", [benchSh, "--workdir", goodDir, "--validate-only"], { encoding: "utf8" });
    assert.equal(okRes.status, 0, `expected private 0700 workdir to pass: ${okRes.stderr}`);

    // 2. Group/world-writable directory is refused fail-closed
    const wideDir = join(rootTmp, "wide");
    mkdirSync(wideDir, { mode: 0o777 });
    chmodSync(wideDir, 0o777);
    const wideRes = spawnSync("bash", [benchSh, "--workdir", wideDir, "--validate-only"], { encoding: "utf8" });
    assert.notEqual(wideRes.status, 0, "group/world-writable workdir must be refused");
    assert.match(wideRes.stderr, /group\/world-writable/i);

    // 3. Symlink workdir is refused fail-closed
    const linkDir = join(rootTmp, "link");
    symlinkSync(goodDir, linkDir);
    const linkRes = spawnSync("bash", [benchSh, "--workdir", linkDir, "--validate-only"], { encoding: "utf8" });
    assert.notEqual(linkRes.status, 0, "symlink workdir must be refused");
    assert.match(linkRes.stderr, /symlink/i);

    // 4. Pre-existing checkout at wrong commit SHA is refused before building
    const badRepoParent = join(rootTmp, "badrepo");
    mkdirSync(badRepoParent, { mode: 0o700 });
    chmodSync(badRepoParent, 0o700);
    const fakePatch = join(badRepoParent, "llama-patched");
    mkdirSync(fakePatch, { mode: 0o700 });
    execFileSync("git", ["init", "-q", fakePatch]);
    execFileSync("git", ["-C", fakePatch, "config", "user.email", "test@example.com"]);
    execFileSync("git", ["-C", fakePatch, "config", "user.name", "Test"]);
    writeFileSync(join(fakePatch, "README.md"), "fake\n");
    execFileSync("git", ["-C", fakePatch, "add", "README.md"]);
    execFileSync("git", ["-C", fakePatch, "commit", "-q", "-m", "fake"]);
    const shaRes = spawnSync("bash", [benchSh, "--workdir", badRepoParent, "--validate-only"], { encoding: "utf8" });
    assert.notEqual(shaRes.status, 0, "unpinned llama-patched commit must be refused");
    assert.match(shaRes.stderr, /expected pinned commit/i);

    console.log("PASS bench.sh workdir security checks (0700 ok, 0777/symlink/unpinned-SHA refused)");
  } finally {
    rmSync(rootTmp, { recursive: true, force: true });
  }
}
