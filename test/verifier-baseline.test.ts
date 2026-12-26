/**
 * Verifier soundness baseline regression suite (Step 0).
 *
 * Pins exact outcomes (exit status, ok, code, and offset where applicable) across:
 *   - All 88 catalog bundles (catalog validate, catalog verify, verify-leaf)
 *   - All 27 examples (verify-elf, verify, verify-leaf, validate-wasm, verify-wasm-leaf)
 *   - Pinned full 0grep commit (when ZERO_0GREP_DIR is set; no 0grep bytes live in this repo)
 *
 * Runs against Node CLI dispatch under `pnpm run test:node` and against the compiled
 * `dist/zero` binary under `pnpm run test:strict` (ZERO_BIN=dist/zero).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveSealedRoutinePaths } from "../src/catalog/validate.ts";
import { runCli as runProjectCli } from "../src/cli/commands.ts";
import { EVALUATOR_COMMANDS, runEvaluator } from "../src/evaluator.ts";
import { BIN, ROOT } from "./harness.ts";

type BasicOutcome = {
  status: number;
  ok: boolean;
  code: string;
};

type OffsetOutcome = BasicOutcome & {
  offset: number | null;
};

type BundleBaseline = {
  path: string;
  target: string;
  isa_profile: string;
  verification_mode: string;
  commands: {
    catalog_validate: BasicOutcome;
    catalog_verify: OffsetOutcome;
    verify_leaf: OffsetOutcome & { profile: string };
  };
};

type ElfExampleBaseline = {
  name: string;
  kind: "elf64";
  target: string;
  profile: string;
  commands: {
    verify_elf: BasicOutcome;
    verify_project: BasicOutcome;
    verify_leaf: OffsetOutcome;
  };
};

type WasmExampleBaseline = {
  name: string;
  kind: "wasm32";
  target: string;
  profile: string;
  commands: {
    fmt_check: BasicOutcome;
    lint_offsets: BasicOutcome;
    lint: BasicOutcome;
    validate_wasm: BasicOutcome;
    verify_wasm_leaf: BasicOutcome;
  };
};

type ComposedExampleBaseline = {
  name: string;
  kind: "composed-caller";
  target: string;
  commands: {
    verify_leaf_by_profile: Record<string, OffsetOutcome>;
  };
};

type ElfProjectExampleBaseline = {
  name: string;
  kind: "elf64-project";
  target: string;
  profile: string;
  commands: {
    catalog_validate: BasicOutcome;
    verify_elf: BasicOutcome;
  };
};

type LeafExampleBaseline = {
  name: string;
  kind: "leaf";
  target: string;
  profile: string;
  file: string;
  commands: {
    catalog_validate: BasicOutcome;
    fmt_check: BasicOutcome;
    lint: BasicOutcome;
    verify_leaf: OffsetOutcome;
  };
};

type ExampleBaseline =
  | ElfExampleBaseline
  | ElfProjectExampleBaseline
  | LeafExampleBaseline
  | WasmExampleBaseline
  | ComposedExampleBaseline;

type ZeroGrepBaseline = {
  pinned_commit: string;
  targets: {
    "linux-x86_64": {
      fmt_check: BasicOutcome;
      lint_offsets: BasicOutcome;
      lint: BasicOutcome;
      verify_elf_standalone: BasicOutcome;
      verify_elf_standalone_bss32m: BasicOutcome;
    };
    "linux-aarch64": {
      fmt_check: BasicOutcome;
      lint_offsets: BasicOutcome;
      lint: BasicOutcome;
      verify_elf_standalone: BasicOutcome;
      range_count: number;
      verify_leaf_counts_by_profile: Record<string, Record<string, number>>;
    };
    "wasm32-browser": {
      fmt_check: BasicOutcome;
      lint_offsets: BasicOutcome;
      lint: BasicOutcome;
      validate_wasm: BasicOutcome;
      verify_wasm_leaf: BasicOutcome;
    };
  };
};

type BaselineDoc = {
  schema: "zerolang-verifier-baseline-v1";
  summary: {
    bundles_total: number;
    bundles_catalog_verify_ok: number;
    bundles_catalog_verify_refused: number;
    examples_total: number;
  };
  bundles: BundleBaseline[];
  examples: ExampleBaseline[];
  zero_grep: ZeroGrepBaseline;
};

const BASELINE: BaselineDoc = JSON.parse(
  readFileSync(join(ROOT, "test", "fixtures", "verifier-baseline.json"), "utf8"),
) as BaselineDoc;

function invokeZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  if (BIN !== "") {
    const res = spawnSync(BIN, [...args], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30_000,
      maxBuffer: 32 * 1024 * 1024,
    });
    return {
      status: res.status ?? -1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  }

  let stdout = "";
  let stderr = "";
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  const origCwd = process.cwd();
  process.stdout.write = ((chunk: string | Uint8Array): boolean => {
    stdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array): boolean => {
    stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stderr.write;

  let status = 0;
  try {
    process.chdir(ROOT);
    const argv = [process.execPath, "src/cli.ts", ...args];
    const cmd = args[0] ?? "";
    status = EVALUATOR_COMMANDS.includes(cmd) ? runEvaluator(argv) : runProjectCli(argv);
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
    process.chdir(origCwd);
  }
  return { status, stdout, stderr };
}

function outcomeOf(args: readonly string[]): BasicOutcome {
  const res = invokeZero(args);
  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = JSON.parse(res.stdout) as Record<string, unknown>;
  } catch {
    parsed = null;
  }
  const ok = parsed !== null && typeof parsed.ok === "boolean" ? parsed.ok : res.status === 0;
  const code = parsed !== null && typeof parsed.code === "string" ? parsed.code : ok ? "ok" : "error";
  return { status: res.status, ok, code };
}

function offsetOutcomeOf(args: readonly string[]): OffsetOutcome {
  const res = invokeZero(args);
  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = JSON.parse(res.stdout) as Record<string, unknown>;
  } catch {
    parsed = null;
  }
  const ok = parsed !== null && typeof parsed.ok === "boolean" ? parsed.ok : res.status === 0;
  const code = parsed !== null && typeof parsed.code === "string" ? parsed.code : ok ? "ok" : "error";
  const offset = parsed !== null && typeof parsed.offset === "number" ? parsed.offset : null;
  return { status: res.status, ok, code, offset };
}

function findBundleDirs(dir: string, relBase: string, out: string[]): void {
  if (existsSync(join(dir, "manifest.json"))) {
    out.push(relBase);
    return;
  }
  for (const name of readdirSync(dir).sort()) {
    const child = join(dir, name);
    if (statSync(child).isDirectory()) {
      findBundleDirs(child, `${relBase}/${name}`, out);
    }
  }
}

function bytesToHex(buf: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < buf.length; i++) {
    parts.push((buf[i] as number).toString(16).padStart(2, "0"));
  }
  return parts.join(" ");
}

function parseRulerHex(filePath: string): Buffer {
  const text = readFileSync(filePath, "utf8");
  const chunks: Buffer[] = [];
  let cursor = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const cut = rawLine.indexOf(";");
    const body = (cut < 0 ? rawLine : rawLine.slice(0, cut)).trim();
    if (body.length === 0) continue;
    const colon = body.indexOf(":");
    if (colon >= 0) {
      const addr = Number.parseInt(body.slice(0, colon).trim().replace(/^0x/i, ""), 16);
      if (addr > cursor) {
        chunks.push(Buffer.alloc(addr - cursor));
        cursor = addr;
      }
    }
    const hex = (colon >= 0 ? body.slice(colon + 1) : body).replace(/\s+/g, "");
    if (hex.length > 0) {
      const buf = Buffer.from(hex, "hex");
      chunks.push(buf);
      cursor += buf.length;
    }
  }
  return Buffer.concat(chunks);
}

function padElfToLoadEnd(buf: Buffer): Buffer {
  const phoff = Number(buf.readBigUInt64LE(32));
  const phnum = buf.readUInt16LE(56);
  let maxEnd = buf.length;
  for (let i = 0; i < phnum; i++) {
    const off = phoff + i * 56;
    if (buf.readUInt32LE(off) === 1) {
      const end = Number(buf.readBigUInt64LE(off + 8)) + Number(buf.readBigUInt64LE(off + 32));
      if (end > maxEnd) maxEnd = end;
    }
  }
  return maxEnd > buf.length ? Buffer.concat([buf, Buffer.alloc(maxEnd - buf.length)]) : buf;
}

test("baseline pins all 112 native catalog bundles and verifies wasm catalog bundles", () => {
  assert.equal(BASELINE.schema, "zerolang-verifier-baseline-v1");
  const liveBundles: string[] = [];
  findBundleDirs(join(ROOT, "catalog"), "catalog", liveBundles);
  liveBundles.sort();

  const nativeBundles: string[] = [];
  const wasmBundles: string[] = [];
  for (const rel of liveBundles) {
    const raw = JSON.parse(readFileSync(join(ROOT, rel, "contract.json"), "utf8")) as { schema?: string };
    if (raw.schema === "zerolang-wasm-contract-v1") {
      wasmBundles.push(rel);
    } else {
      nativeBundles.push(rel);
    }
  }

  assert.equal(nativeBundles.length, 238, "expected 238 native catalog bundles in tree");
  assert.equal(BASELINE.bundles.length, nativeBundles.length);
  assert.deepEqual(
    BASELINE.bundles.map((b) => b.path),
    nativeBundles,
    "catalog bundle list drifted from verifier-baseline.json",
  );

  for (const wasmRel of wasmBundles) {
    const val = outcomeOf(["catalog", "validate", "--dir", wasmRel, "--json"]);
    assert.deepEqual(val, { status: 0, ok: true, code: "valid" }, `${wasmRel} catalog validate failed`);
    const contract = JSON.parse(readFileSync(join(ROOT, wasmRel, "contract.json"), "utf8")) as {
      wasm_features?: string[];
    };
    if (Array.isArray(contract.wasm_features) && contract.wasm_features.length > 0) {
      const unauth = offsetOutcomeOf(["catalog", "verify", "--dir", wasmRel, "--json"]);
      assert.deepEqual(
        unauth,
        { status: 1, ok: false, code: "wasm-feature-unauthorized", offset: null },
        `${wasmRel} default catalog verify must fail closed without --wasm-features`,
      );
      const ver = offsetOutcomeOf([
        "catalog", "verify", "--dir", wasmRel, "--wasm-features", contract.wasm_features.join(","), "--json",
      ]);
      assert.deepEqual(ver, { status: 0, ok: true, code: "verified", offset: null }, `${wasmRel} opt-in catalog verify failed`);
    } else {
      const ver = offsetOutcomeOf(["catalog", "verify", "--dir", wasmRel, "--json"]);
      assert.deepEqual(ver, { status: 0, ok: true, code: "verified", offset: null }, `${wasmRel} catalog verify failed`);
    }
  }

  let catalogOk = 0;
  let catalogRefused = 0;
  for (const entry of BASELINE.bundles) {
    const resolvedPaths = resolveSealedRoutinePaths(join(ROOT, entry.path));
    assert.equal(resolvedPaths.ok, true, `${entry.path} failed to resolve sealed routine source path`);
    const hexPath = join(entry.path, resolvedPaths.codeHexRelPath);

    const val = outcomeOf(["catalog", "validate", "--dir", entry.path, "--json"]);
    assert.deepEqual(val, entry.commands.catalog_validate, `${entry.path} catalog validate drifted`);

    const ver = offsetOutcomeOf(["catalog", "verify", "--dir", entry.path, "--json"]);
    assert.deepEqual(ver, entry.commands.catalog_verify, `${entry.path} catalog verify drifted`);
    if (ver.ok) catalogOk += 1;
    else catalogRefused += 1;

    const leaf = offsetOutcomeOf([
      "verify-leaf",
      "--target",
      entry.target,
      "--profile",
      entry.commands.verify_leaf.profile,
      "--file",
      hexPath,
      "--json",
    ]);
    assert.deepEqual(
      { profile: entry.commands.verify_leaf.profile, ...leaf },
      entry.commands.verify_leaf,
      `${entry.path} verify-leaf (${entry.commands.verify_leaf.profile}) drifted`,
    );
  }

  assert.equal(catalogOk, BASELINE.summary.bundles_catalog_verify_ok);
  assert.equal(catalogRefused, BASELINE.summary.bundles_catalog_verify_refused);
  assert.equal(catalogOk, 238);
  assert.equal(catalogRefused, 0);
});

test("baseline pins all 28 examples by target, profile, and command", () => {
  const liveExamples = readdirSync(join(ROOT, "examples"))
    .filter((name) => name !== "README.md" && name !== "_harness.ts" && name !== "bevy-mesh-load")
    .sort();
  assert.equal(liveExamples.length, 28, "expected 28 examples in tree");
  assert.equal(BASELINE.examples.length, liveExamples.length);
  assert.deepEqual(
    BASELINE.examples.map((e) => e.name),
    liveExamples,
    "examples list drifted from verifier-baseline.json",
  );

  const tmp = mkdtempSync(join(tmpdir(), "zl-baseline-ex-"));
  try {
    const resolveExampleHex = (exDir: string, archSubdir: string, filename: string): string => {
      const v2 = join(exDir, "src", archSubdir, filename);
      return existsSync(join(ROOT, v2)) ? v2 : join(exDir, filename);
    };
    for (const entry of BASELINE.examples) {
      const dir = join("examples", entry.name);
      if (entry.kind === "wasm32") {
        const hexPath = resolveExampleHex(dir, "wasm32", "ocean.hex");
        const wasmPath = join(dir, "ocean.wasm");
        assert.deepEqual(
          outcomeOf(["fmt", "--target", entry.target, "--file", hexPath, "--check"]),
          entry.commands.fmt_check,
          `${entry.name} fmt --check drifted`,
        );
        assert.deepEqual(
          outcomeOf(["lint-offsets", "--target", entry.target, "--file", hexPath]),
          entry.commands.lint_offsets,
          `${entry.name} lint-offsets drifted`,
        );
        assert.deepEqual(
          outcomeOf(["lint", "--target", entry.target, "--file", hexPath]),
          entry.commands.lint,
          `${entry.name} lint drifted`,
        );
        assert.deepEqual(
          outcomeOf(["validate-wasm", "--wasm", wasmPath, "--target", entry.target, "--require-padded", "--json"]),
          entry.commands.validate_wasm,
          `${entry.name} validate-wasm drifted`,
        );
        assert.deepEqual(
          outcomeOf(["verify-wasm-leaf", "--wasm", wasmPath, "--target", entry.target, "--json"]),
          entry.commands.verify_wasm_leaf,
          `${entry.name} verify-wasm-leaf drifted`,
        );
      } else if (entry.kind === "composed-caller") {
        const callerPath = resolveExampleHex(dir, "x86_64", "caller.hex");
        for (const [profile, expected] of Object.entries(entry.commands.verify_leaf_by_profile)) {
          const got = offsetOutcomeOf([
            "verify-leaf",
            "--target",
            entry.target,
            "--profile",
            profile,
            "--file",
            callerPath,
            "--json",
          ]);
          assert.deepEqual(got, expected, `${entry.name} verify-leaf (${profile}) drifted`);
        }
      } else if (entry.kind === "elf64-project") {
        assert.deepEqual(
          outcomeOf(["catalog", "validate", "--dir", dir, "--json"]),
          entry.commands.catalog_validate,
          `${entry.name} catalog validate drifted`,
        );
        const hexPath = resolveExampleHex(dir, "x86_64", `${entry.name}.hex`);
        const binPath = join(tmp, `${entry.name}.bin`);
        const packed = invokeZero(["pack", "--file", hexPath, "--out", binPath]);
        assert.equal(packed.status, 0, `${entry.name} pack failed: ${packed.stderr}`);
        assert.deepEqual(
          outcomeOf([
            "verify-elf",
            "--elf",
            binPath,
            "--project",
            dir,
            "--layout",
            "standalone",
            "--require-guard-gaps",
            "--json",
          ]),
          entry.commands.verify_elf,
          `${entry.name} verify-elf drifted`,
        );
      } else if (entry.kind === "leaf") {
        const hexPath = join(dir, entry.file);
        assert.deepEqual(
          outcomeOf(["catalog", "validate", "--dir", dir, "--json"]),
          entry.commands.catalog_validate,
          `${entry.name} catalog validate drifted`,
        );
        assert.deepEqual(
          outcomeOf(["fmt", "--target", entry.target, "--file", hexPath, "--check"]),
          entry.commands.fmt_check,
          `${entry.name} fmt --check drifted`,
        );
        assert.deepEqual(
          outcomeOf(["lint", "--target", entry.target, "--file", hexPath]),
          entry.commands.lint,
          `${entry.name} lint drifted`,
        );
        assert.deepEqual(
          offsetOutcomeOf([
            "verify-leaf",
            "--target",
            entry.target,
            "--profile",
            entry.profile,
            "--file",
            hexPath,
            "--json",
          ]),
          entry.commands.verify_leaf,
          `${entry.name} verify-leaf drifted`,
        );
      } else {
        const hexPath = resolveExampleHex(dir, "x86_64", `${entry.name}.hex`);
        const binPath = join(tmp, `${entry.name}.bin`);
        const packed = invokeZero(["pack", "--file", hexPath, "--out", binPath]);
        assert.equal(packed.status, 0, `${entry.name} pack failed: ${packed.stderr}`);
        const bin = readFileSync(binPath);
        const pdir = join(tmp, `proj-${entry.name}`);
        mkdirSync(join(pdir, "tests"), { recursive: true });
        writeFileSync(join(pdir, "app"), bin);
        writeFileSync(join(pdir, "intent.md"), `# ${entry.name}\n`);
        writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
        const codeLen = bin.length - 176;
        writeFileSync(
          join(pdir, "project.json"),
          JSON.stringify({
            schema: "zerolang-project-v1",
            target: entry.target,
            abi: entry.profile,
            ranges: [{ range_id: "main", file_offset: 176, capacity: codeLen, used_length: codeLen, allowed_edges: [] }],
          }),
        );

        assert.deepEqual(
          outcomeOf(["verify-elf", "--elf", binPath, "--project", pdir, "--layout", "standalone", "--json"]),
          entry.commands.verify_elf,
          `${entry.name} verify-elf drifted`,
        );
        assert.deepEqual(
          outcomeOf(["verify", "--project", pdir, "--layout", "standalone", "--json"]),
          entry.commands.verify_project,
          `${entry.name} verify drifted`,
        );
        assert.deepEqual(
          offsetOutcomeOf([
            "verify-leaf",
            "--target",
            entry.target,
            "--profile",
            entry.profile,
            "--hex",
            bytesToHex(bin.subarray(176)),
            "--json",
          ]),
          entry.commands.verify_leaf,
          `${entry.name} verify-leaf drifted`,
        );
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("baseline pins full 0grep outcomes across x86-64, arm64, and wasm32 when ZERO_0GREP_DIR is set", (t) => {
  const zgDir = process.env.ZERO_0GREP_DIR;
  if (zgDir === undefined || zgDir.length === 0) {
    t.skip("ZERO_0GREP_DIR not set (0grep is private and not vendored in zerolang)");
    return;
  }

  const expected = BASELINE.zero_grep;
  const rev = spawnSync("git", ["-C", zgDir, "rev-parse", "HEAD"], { encoding: "utf8" });
  assert.equal(rev.status, 0, `git rev-parse failed in ZERO_0GREP_DIR=${zgDir}: ${rev.stderr}`);
  assert.equal(
    rev.stdout.trim(),
    expected.pinned_commit,
    `ZERO_0GREP_DIR HEAD must match pinned commit ${expected.pinned_commit}`,
  );

  const tmp = mkdtempSync(join(tmpdir(), "zl-baseline-0grep-"));
  try {
    // 1. linux-x86_64
    const x64Hex = join(zgDir, "0grep.hex");
    assert.deepEqual(
      outcomeOf(["fmt", "--target", "linux-x86_64", "--file", x64Hex, "--check"]),
      expected.targets["linux-x86_64"].fmt_check,
    );
    assert.deepEqual(
      outcomeOf(["lint-offsets", "--target", "linux-x86_64", "--file", x64Hex]),
      expected.targets["linux-x86_64"].lint_offsets,
    );
    assert.deepEqual(
      outcomeOf(["lint", "--target", "linux-x86_64", "--file", x64Hex]),
      expected.targets["linux-x86_64"].lint,
    );
    const x64Full = padElfToLoadEnd(parseRulerHex(x64Hex));
    const x64Elf = join(tmp, "0grep-x64.elf");
    const x64Proj = join(tmp, "0grep-x64-proj");
    mkdirSync(join(x64Proj, "tests"), { recursive: true });
    writeFileSync(x64Elf, x64Full);
    writeFileSync(join(x64Proj, "app"), x64Full);
    writeFileSync(join(x64Proj, "intent.md"), "# 0grep x64\n");
    writeFileSync(join(x64Proj, "tests", "public.json"), '{"cases":[]}\n');
    const x64Ranges: { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[] }[] = [];
    for (let off = 0x120, idx = 0; off < 0x3e000; off += 65536, idx += 1) {
      const len = Math.min(65536, 0x3e000 - off);
      x64Ranges.push({ range_id: `text_${String(idx)}`, file_offset: off, capacity: len, used_length: len, allowed_edges: [] });
    }
    writeFileSync(
      join(x64Proj, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "linux-x86_64",
        abi: "zerolang-module-v1",
        ranges: x64Ranges,
      }),
    );
    assert.deepEqual(
      outcomeOf(["verify-elf", "--elf", x64Elf, "--project", x64Proj, "--layout", "standalone", "--json"]),
      expected.targets["linux-x86_64"].verify_elf_standalone,
    );
    assert.deepEqual(
      outcomeOf(["verify-elf", "--elf", x64Elf, "--project", x64Proj, "--layout", "standalone", "--max-bss-bytes", "33554432", "--json"]),
      expected.targets["linux-x86_64"].verify_elf_standalone_bss32m,
    );

    // 2. linux-aarch64
    const armHex = join(zgDir, "0grep-arm64.hex");
    const armProjDir = join(zgDir, "arm64");
    assert.deepEqual(
      outcomeOf(["fmt", "--target", "linux-aarch64", "--file", armHex, "--check"]),
      expected.targets["linux-aarch64"].fmt_check,
    );
    assert.deepEqual(
      outcomeOf(["lint-offsets", "--target", "linux-aarch64", "--file", armHex]),
      expected.targets["linux-aarch64"].lint_offsets,
    );
    assert.deepEqual(
      outcomeOf(["lint", "--target", "linux-aarch64", "--file", armHex]),
      expected.targets["linux-aarch64"].lint,
    );
    const armBuf = parseRulerHex(armHex);
    const armElf = join(tmp, "0grep-arm64.elf");
    writeFileSync(armElf, padElfToLoadEnd(armBuf));
    assert.deepEqual(
      outcomeOf(["verify-elf", "--elf", armElf, "--project", armProjDir, "--layout", "standalone", "--require-guard-gaps", "--json"]),
      expected.targets["linux-aarch64"].verify_elf_standalone,
    );
    const armProj = JSON.parse(readFileSync(join(armProjDir, "project.json"), "utf8")) as {
      ranges: { range_id: string; file_offset: number; used_length: number }[];
    };
    assert.equal(armProj.ranges.length, expected.targets["linux-aarch64"].range_count);
    for (const [profile, expectedCounts] of Object.entries(expected.targets["linux-aarch64"].verify_leaf_counts_by_profile)) {
      const counts: Record<string, number> = {};
      for (const r of armProj.ranges) {
        const hex = bytesToHex(armBuf.subarray(r.file_offset, r.file_offset + r.used_length));
        const res = outcomeOf(["verify-leaf", "--target", "linux-aarch64", "--profile", profile, "--hex", hex, "--json"]);
        const key = `${res.ok ? "ok" : "refused"}:${res.code}`;
        counts[key] = (counts[key] ?? 0) + 1;
      }
      assert.deepEqual(
        Object.fromEntries(Object.entries(counts).sort()),
        expectedCounts,
        `0grep-arm64 verify-leaf counts drifted for ${profile}`,
      );
    }

    // 3. wasm32-browser
    const wasmHex = join(zgDir, "wasm", "0grep-wasm.hex");
    const wasmBin = join(zgDir, "wasm", "0grep.wasm");
    assert.deepEqual(
      outcomeOf(["fmt", "--target", "wasm32-browser", "--file", wasmHex, "--check"]),
      expected.targets["wasm32-browser"].fmt_check,
    );
    assert.deepEqual(
      outcomeOf(["lint-offsets", "--target", "wasm32-browser", "--file", wasmHex]),
      expected.targets["wasm32-browser"].lint_offsets,
    );
    assert.deepEqual(
      outcomeOf(["lint", "--target", "wasm32-browser", "--file", wasmHex]),
      expected.targets["wasm32-browser"].lint,
    );
    assert.deepEqual(
      outcomeOf(["validate-wasm", "--wasm", wasmBin, "--target", "wasm32-browser", "--require-padded", "--json"]),
      expected.targets["wasm32-browser"].validate_wasm,
    );
    assert.deepEqual(
      outcomeOf(["verify-wasm-leaf", "--wasm", wasmBin, "--target", "wasm32-browser", "--json"]),
      expected.targets["wasm32-browser"].verify_wasm_leaf,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
