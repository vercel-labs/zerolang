import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseSourceUnsafeMarkers } from "../src/audit/exceptions.ts";
import { createCatalogSnapshotRegistry } from "../src/catalog/place.ts";
import { computeBundleDigest } from "../src/catalog/validate.ts";
import { digestBytes } from "../src/receipt/receipt.ts";
import { verifyElfAgainstProject } from "../src/verify/elf-project.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { deriveAllowedSyscalls } from "../src/verify/syscalls.ts";
import { ROOT, readHexFile, runCli, copyCatalogBundle } from "./harness.ts";

function fresh(prefix: string = "zerolang-p2-sec-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function parseOut(res: { stdout: string }): Record<string, unknown> {
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

test("repro 1: untrusted tests/fuzz.json cannot widen seccomp allow_syscalls beyond verified derived syscalls", () => {
  const dir = fresh("zerolang-sec-fuzz-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);

  // Attacker writes a widened allow_syscalls list into untrusted tests/fuzz.json
  writeFileSync(
    join(dir, "tests", "fuzz.json"),
    JSON.stringify({
      schema: "zerolang-fuzz-v1",
      seed: 1,
      iterations: 2,
      max_input: 64,
      allow_syscalls: "read,write,openat,mmap,exit_group",
    }),
  );
  const res = runCli(["fuzz", "--project", dir, "--iterations", "2", "--seed", "1"]);
  assert.equal(res.status, 1, "untrusted fuzz.json widening allow_syscalls must be refused");
  const json = parseOut(res);
  assert.equal(json.ok, false);
  assert.equal(json.code, "fuzz-config-invalid");

  // Also test "elf-static" widening in untrusted fuzz.json
  writeFileSync(
    join(dir, "tests", "fuzz.json"),
    JSON.stringify({
      schema: "zerolang-fuzz-v1",
      seed: 1,
      iterations: 2,
      max_input: 64,
      allow_syscalls: "elf-static",
    }),
  );
  const res2 = runCli(["fuzz", "--project", dir, "--iterations", "2", "--seed", "1"]);
  assert.equal(res2.status, 1, "untrusted fuzz.json requesting elf-static must be refused");
  assert.equal(parseOut(res2).code, "fuzz-config-invalid");
});

test("repro 2: deriveAllowedSyscalls rejects arbitrary or comma-injected syscall:* strings", () => {
  const derived = deriveAllowedSyscalls([
    {
      span_id: "malicious",
      span_kind: "catalog",
      file_offset: 0x1000,
      bytes_hex: "0f 05",
      encoding: "syscall",
      allowed: true,
      side_effect_class: "syscall:read,execve,socket",
    },
    {
      span_id: "execve_site",
      span_kind: "catalog",
      file_offset: 0x1010,
      bytes_hex: "0f 05",
      encoding: "syscall",
      allowed: true,
      side_effect_class: "syscall:execve",
    },
  ]);
  assert.equal(derived.includes("execve"), false, "execve must never be derived");
  assert.equal(derived.includes("socket"), false, "socket must never be derived");
  assert.equal(derived.some((s) => s.indexOf(",") >= 0), false, "comma-injected syscall name must be rejected");
});

test("repro 3: opcode-ext exception cannot waive banned opcodes (ud2/hlt/int/sysenter) in a raw-range project", () => {
  const dir = fresh("zerolang-sec-banned-");
  mkdirSync(join(dir, "tests"), { recursive: true });
  // Raw range containing ud2 (`0f 0b`) + ret (`c3`) — no ELF header, so only verifyLeaf + audit runs
  const code = [0x0f, 0x0b, 0xc3];
  writeFileSync(join(dir, "app"), Buffer.from(code));
  writeFileSync(join(dir, "intent.md"), "# raw range\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: "zerolang-project-v1",
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      ranges: [{ range_id: "r0", file_offset: 0, capacity: 3, used_length: 3, allowed_edges: [] }],
    }),
  );
  writeFileSync(
    join(dir, "exceptions.json"),
    JSON.stringify({
      schema: "zerolang-exceptions-v1",
      max_exceptions: 1,
      exceptions: [
        {
          id: "smuggle-ud2",
          range_id: "r0",
          offset: 0,
          length: 2,
          bytes_sha256: digestBytes([0x0f, 0x0b]),
          kind: "opcode-ext",
          invariant: "trying to waive banned ud2",
          mitigation: "none",
          reviewed_by: "attacker",
        },
      ],
    }),
  );

  const res = runCli(["verify", "--project", dir, "--full"]);
  assert.equal(res.status, 1, "opcode-ext must NEVER waive banned ud2");
  assert.equal(parseOut(res).ok, false);
});

test("repro 4: rogue exceptions.json added after receipt publication is detected by zero receipt", () => {
  const dir = fresh("zerolang-sec-receipt-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);
  // Drop an unauthenticated exceptions.json into the project directory
  writeFileSync(
    join(dir, "exceptions.json"),
    JSON.stringify({
      schema: "zerolang-exceptions-v1",
      max_exceptions: 1,
      exceptions: [],
    }),
  );
  const res = runCli(["receipt", "--project", dir]);
  assert.equal(res.status, 1, "zero receipt must reject unauthenticated exceptions.json");
  assert.equal(parseOut(res).code, "receipt-untrusted");
});

test("repro 5: audit rejects unused exception pointing at harmless offset and rejects --source bytes diverging from app", () => {
  const dir = fresh("zerolang-sec-audit-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);
  const appPath = join(dir, "app");
  const appBytes = Buffer.from(readFileSync(appPath));
  const leafOff = 0x1100;
  // Offset 0..2: unguarded read (`0f b6 07`), Offset 3: `90` (nop), Offset 4: `c3` (ret)
  appBytes[leafOff] = 0x0f;
  appBytes[leafOff + 1] = 0xb6;
  appBytes[leafOff + 2] = 0x07;
  appBytes[leafOff + 3] = 0x90;
  appBytes[leafOff + 4] = 0xc3;
  writeFileSync(appPath, appBytes);
  // Update used_length to 5 in project.json
  const proj = JSON.parse(readFileSync(join(dir, "project.json"), "utf8"));
  proj.ranges[0].used_length = 5;
  writeFileSync(join(dir, "project.json"), JSON.stringify(proj, null, 2));

  // Exception points at harmless nop at offset 3 instead of failing offset 0 -> must fail as exception-unused
  writeFileSync(
    join(dir, "exceptions.json"),
    JSON.stringify({
      schema: "zerolang-exceptions-v1",
      max_exceptions: 1,
      exceptions: [
        {
          id: "wrong-offset",
          range_id: "leaf_main",
          offset: 3,
          length: 1,
          bytes_sha256: digestBytes([0x90]),
          kind: "mem-bounds",
          invariant: "points at harmless nop",
          mitigation: "none",
          reviewed_by: "reviewer",
        },
      ],
    }),
  );
  const auditUnused = runCli(["audit", "--project", dir]);
  assert.equal(auditUnused.status, 1, "exception not covering failing site must fail audit");
  assert.equal(parseOut(auditUnused).code, "exception-unused");

  // Now point exception at real failing offset 0, but pass a --source file whose bytes at offset 0 are innocent nops
  writeFileSync(
    join(dir, "exceptions.json"),
    JSON.stringify({
      schema: "zerolang-exceptions-v1",
      max_exceptions: 1,
      exceptions: [
        {
          id: "real-site",
          range_id: "leaf_main",
          offset: 0,
          length: 3,
          bytes_sha256: digestBytes([0x0f, 0xb6, 0x07]),
          kind: "mem-bounds",
          invariant: "bounds checked by caller",
          mitigation: "fuzzing",
          reviewed_by: "reviewer",
        },
      ],
    }),
  );
  const decoySrc = join(dir, "decoy.hex");
  writeFileSync(decoySrc, "0000: 90 90 90 ; @unsafe(id=real-site, kind=mem-bounds) fake nops\n0003: 90\n0004: c3\n");
  const auditDecoy = runCli(["audit", "--project", dir, "--source", decoySrc, "--range", "leaf_main"]);
  assert.equal(auditDecoy.status, 1, "decoy --source bytes disagreeing with app must fail audit");
  assert.equal(parseOut(auditDecoy).code, "exception-stale");
});

test("repro 6: malformed @unsafe comments fail closed and NaN --timeout-ms is rejected as usage error", () => {
  const malformed = parseSourceUnsafeMarkers("0000: 90 ; @unsafe (id=foo, kind=mem-bounds) nop\n", "bad.hex");
  assert.equal(malformed.ok, false, "malformed @unsafe comment must fail closed, not be silently ignored");

  const dir = fresh("zerolang-sec-nan-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);
  const nanRes = runCli(["fuzz", "--project", dir, "--timeout-ms", "NaN"]);
  assert.equal(nanRes.status, 2, "NaN --timeout-ms must be refused with exit 2");
});

test("a range that declares bytes past the end of app is refused, not verified on a shorter leaf", () => {
  const dir = fresh("zerolang-sec-trunc-");
  mkdirSync(join(dir, "tests"), { recursive: true });
  // Three real bytes (`xor eax, eax; ret`) declared as eight: the image does not hold the
  // other five, and a verify that read only what is there would certify a shorter leaf.
  writeFileSync(join(dir, "app"), Buffer.from([0x31, 0xc0, 0xc3]));
  writeFileSync(join(dir, "intent.md"), "# truncated image\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  const projectPath = join(dir, "project.json");
  const project = {
    schema: "zerolang-project-v1",
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    ranges: [{ range_id: "leaf_main", file_offset: 0, capacity: 8, used_length: 8, allowed_edges: [] }],
  };
  writeFileSync(projectPath, JSON.stringify(project));

  const res = runCli(["verify", "--project", dir, "--full"]);
  assert.equal(res.status, 1, "a range past the end of app must be refused");
  const json = parseOut(res);
  assert.equal(json.ok, false);
  assert.equal(json.code, "image-truncated");

  // The declared length the image does hold verifies, so the refusal names the declaration.
  project.ranges[0]!.used_length = 3;
  writeFileSync(projectPath, JSON.stringify(project));
  const ok = runCli(["verify", "--project", dir, "--full"]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.equal(parseOut(ok).ok, true);
});

test("a wasm project with no ranges still fails when the module does not verify", () => {
  const dir = fresh("zerolang-sec-wasm-empty-");
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "intent.md"), "# wasm module\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  // A module whose version field is wrong: `verifyWasmModuleLeaf` refuses it at offset 4.
  writeFileSync(join(dir, "app"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00]));
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: "zerolang-project-v1",
      target: "wasm32-browser",
      abi: "zerolang-wasm32-browser-v1",
      ranges: [],
    }),
  );

  const res = runCli(["verify", "--project", dir]);
  assert.equal(res.status, 1, "a module failure must fail the project even with no ranges");
  const json = parseOut(res);
  assert.equal(json.ok, false);
  assert.equal(json.code, "wasm-bad-version");

  // The same empty range table over a module the verifier accepts passes.
  writeFileSync(join(dir, "app"), readFileSync(new URL("../examples/ocean-wasm/ocean.wasm", import.meta.url)));
  const ok = runCli(["verify", "--project", dir]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.equal(parseOut(ok).ok, true);
});

test("an exception waives only the violation it covers, and a later uncovered read fails the range", () => {
  const dir = fresh("zerolang-sec-waiver-span-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);
  const appPath = join(dir, "app");
  const app = Buffer.from(readFileSync(appPath));
  const leafOff = 0x1100;
  // `movzx eax, byte [rdi]` is the covered read and `movzx ecx, byte [rdi+1]` reads one byte
  // past it, which no exception covers. A span that returns may not write memory, so the two
  // violations are reads; only the first has an approved exception.
  const covered = [0x0f, 0xb6, 0x07];
  const uncovered = [0x0f, 0xb6, 0x4f, 0x01];
  const code = covered.concat(uncovered, [0xc3]);
  for (let i = 0; i < code.length; i++) {
    app[leafOff + i] = code[i] as number;
  }
  writeFileSync(appPath, app);
  const projectPath = join(dir, "project.json");
  const project = JSON.parse(readFileSync(projectPath, "utf8")) as {
    ranges: { range_id: string; used_length: number }[];
  };
  project.ranges[0]!.used_length = code.length;
  writeFileSync(projectPath, JSON.stringify(project, null, 2));

  const exceptionsPath = join(dir, "exceptions.json");
  const exceptions = {
    schema: "zerolang-exceptions-v1",
    max_exceptions: 2,
    exceptions: [
      {
        id: "covered-read",
        range_id: "leaf_main",
        offset: 0,
        length: covered.length,
        bytes_sha256: digestBytes(covered),
        kind: "mem-bounds",
        invariant: "the caller checks the first byte",
        mitigation: "none",
        reviewed_by: "reviewer",
      },
    ],
  };
  writeFileSync(exceptionsPath, JSON.stringify(exceptions, null, 2));

  const res = runCli(["verify", "--project", dir, "--full"]);
  assert.equal(res.status, 1, "a store the exception does not cover must fail the range");
  const json = parseOut(res) as {
    ok: boolean;
    code: string;
    ranges: { offset: number | null; code: string; waivers?: string[] }[];
  };
  assert.equal(json.ok, false);
  assert.equal(json.code, "illegal-memory-access");
  assert.equal(json.ranges[0]?.offset, covered.length, "the failure is the read after the waived one");
  assert.deepEqual(json.ranges[0]?.waivers, ["covered-read"]);

  // With an exception on the second read too, verification continues through the range and
  // both violations are waived by the exception that covers each one.
  exceptions.exceptions.push({
    id: "covered-second-read",
    range_id: "leaf_main",
    offset: covered.length,
    length: uncovered.length,
    bytes_sha256: digestBytes(uncovered),
    kind: "mem-bounds",
    invariant: "the caller checks the store",
    mitigation: "none",
    reviewed_by: "reviewer",
  });
  writeFileSync(exceptionsPath, JSON.stringify(exceptions, null, 2));

  const both = runCli(["verify", "--project", dir, "--full"]);
  assert.equal(both.status, 0, both.stdout + both.stderr);
  const bothJson = parseOut(both) as {
    ok: boolean;
    ranges: { code: string; waived_by: string | null; waivers?: string[] }[];
  };
  assert.equal(bothJson.ok, true);
  assert.equal(bothJson.ranges[0]?.code, "waived");
  assert.deepEqual(bothJson.ranges[0]?.waivers, ["covered-read", "covered-second-read"]);
});

test("many waived spans are verified in one bounded pass", () => {
  // 32,767 unguarded stores followed by a ret: every store needs its own exception, so this
  // is the ledger size the waiver index has to handle without re-verifying the range.
  const dir = fresh("zerolang-sec-many-waivers-");
  mkdirSync(join(dir, "tests"), { recursive: true });
  const store = [0x88, 0x07];
  const code: number[] = [];
  for (let i = 0; i < 32_767; i++) {
    code.push(store[0] as number, store[1] as number);
  }
  code.push(0xc3);
  writeFileSync(join(dir, "app"), Buffer.from(code));
  writeFileSync(join(dir, "intent.md"), "# many waived stores\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: "zerolang-project-v1",
      target: "linux-x86_64",
      abi: "zerolang-module-v1",
      ranges: [{ range_id: "body", file_offset: 0, capacity: 65536, used_length: code.length, allowed_edges: [] }],
    }),
  );
  const exceptions: object[] = [];
  for (let i = 0; i < 1_024; i++) {
    exceptions.push({
      id: "w" + String(i),
      range_id: "body",
      offset: 2 * i,
      length: 2,
      bytes_sha256: digestBytes(store),
      kind: "mem-bounds",
      invariant: "the caller checks this store",
      mitigation: "none",
      reviewed_by: "reviewer",
    });
  }
  const writeLedger = (count: number): void => {
    writeFileSync(
      join(dir, "exceptions.json"),
      JSON.stringify({ schema: "zerolang-exceptions-v1", max_exceptions: 1_024, exceptions: exceptions.slice(0, count) }),
    );
  };

  // With every waived store covered up to offset 2046, the first uncovered store ends the
  // range in the same pass that waived the ones before it.
  writeLedger(1_024);
  const started = process.hrtime.bigint();
  const partial = runCli(["verify", "--project", dir, "--full"]);
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1_000_000;
  const partialJson = parseOut(partial) as {
    ok: boolean;
    code: string;
    ranges: { offset: number | null; waivers?: string[] }[];
  };
  assert.equal(partial.status, 1);
  assert.equal(partialJson.ok, false);
  assert.equal(partialJson.code, "illegal-memory-access");
  assert.equal(partialJson.ranges[0]?.offset, 2_048, "the first store past the covered spans fails the range");
  assert.equal(partialJson.ranges[0]?.waivers?.length, 1_024, "every covered store before it was waived");

  // The work does not grow with the restart count: the whole run stays well inside the
  // budget a single analysis pass needs.
  assert.equal(elapsedMs < 30_000, true, `verification with 1,024 waived spans took ${elapsedMs.toFixed(0)} ms`);

  // The ledger ceiling is 1,024 entries, so the same 1,024 stores as the whole range is the
  // case where every violation is covered: it verifies in the one pass.
  const shortCode: number[] = [];
  for (let i = 0; i < 1_024; i++) {
    shortCode.push(store[0] as number, store[1] as number);
  }
  shortCode.push(0xc3);
  writeFileSync(join(dir, "app"), Buffer.from(shortCode));
  const project = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { used_length: number }[];
  };
  project.ranges[0]!.used_length = shortCode.length;
  writeFileSync(join(dir, "project.json"), JSON.stringify(project));
  const startedAll = process.hrtime.bigint();
  const all = runCli(["verify", "--project", dir, "--full"]);
  const elapsedAllMs = Number(process.hrtime.bigint() - startedAll) / 1_000_000;
  const allJson = parseOut(all) as { ok: boolean; ranges: { code: string; waivers?: string[] }[] };
  assert.equal(all.status, 0, all.stdout.slice(0, 400) + all.stderr);
  assert.equal(allJson.ok, true);
  assert.equal(allJson.ranges[0]?.code, "waived");
  assert.equal(allJson.ranges[0]?.waivers?.length, 1_024);
  assert.equal(elapsedAllMs < 30_000, true, `verification with 1,024 waived spans over the whole range took ${elapsedAllMs.toFixed(0)} ms`);
});

test("repro 7: relocating an authored range in project.json invalidates receipt cache during zero verify", () => {
  const dir = fresh("zerolang-sec-cache-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);
  // Copy leaf_main's exact bytes to a shifted file_offset inside the same image and edit project.json
  // without changing leaf_main's bytes -> receipt cache MUST NOT skip verification!
  const projPath = join(dir, "project.json");
  const proj = JSON.parse(readFileSync(projPath, "utf8"));
  const origOff = proj.ranges[0].file_offset;
  const app = Buffer.from(readFileSync(join(dir, "app")));
  const slice = app.subarray(origOff, origOff + proj.ranges[0].used_length);
  // Shift range by +4 bytes (inside RX segment) with identical bytes
  const newOff = origOff + 4;
  slice.copy(app, newOff);
  writeFileSync(join(dir, "app"), app);
  proj.ranges[0].file_offset = newOff;
  proj.ranges[0].capacity = proj.ranges[0].capacity - 4;
  writeFileSync(projPath, JSON.stringify(proj, null, 2));

  const res = runCli(["verify", "--project", dir]);
  const json = parseOut(res) as { cached_ranges: number; ok: boolean };
  assert.equal(json.cached_ranges, 0, "relocated range must not hit receipt cache");
});

test("repro 8: fuzz --project on a wasm32 project enforces caller timeout, cpu, and memory limits clamped to ceilings", () => {
  // Minimal wasm32 module: 1 memory page (64 KiB), export "ok" (() -> ()), export "spin" (infinite loop).
  const wasmHex =
    "0061736d01000000" +
    "010401600000" +
    "0303020000" +
    "0503010001" +
    "070d02026f6b0000047370696e0001" +
    "0a0c0202000b070003400c000b0b";
  const wasmBytes = Buffer.from(wasmHex, "hex");
  const dir = fresh("zerolang-sec-wasm-limits-");
  writeFileSync(join(dir, "app"), wasmBytes);
  writeFileSync(join(dir, "intent.md"), "# Wasm limits test\n");
  writeFileSync(join(dir, "project.json"), JSON.stringify({
    schema: "zerolang-project-v1",
    target: "wasm32-browser",
    abi: "zerolang-wasm32-browser-v1",
    ranges: [{
      range_id: "code_section",
      file_offset: 0,
      capacity: wasmBytes.length,
      used_length: wasmBytes.length,
      allowed_edges: [],
    }],
  }, null, 2));
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');

  // 1. Tight --rss-bytes (32 KiB < 1 Wasm page = 64 KiB) must refuse instantiation.
  const tightMem = runCli([
    "fuzz", "--project", dir, "--invoke", "ok", "--iterations", "1", "--rss-bytes", "32768",
  ]);
  assert.equal(tightMem.status, 1, tightMem.stdout + tightMem.stderr);
  const tightMemJson = parseOut(tightMem) as { ok: boolean; code: string };
  assert.equal(tightMemJson.ok, false);
  assert.equal(tightMemJson.code, "instantiate-error");

  // 2. Tight --timeout-ms 25 on infinite loop must pass timeoutMs=25 and stop at the requested cap.
  const t0 = performance.now();
  const tightTimeout = runCli([
    "fuzz", "--project", dir, "--invoke", "spin", "--iterations", "1", "--timeout-ms", "25",
  ]);
  const elapsedMs = performance.now() - t0;
  assert.equal(tightTimeout.status, 0, tightTimeout.stdout + tightTimeout.stderr);
  const ttJson = parseOut(tightTimeout) as {
    ok: boolean;
    fuzz: { timeouts: number; limits: { timeoutMs: number; maxMemoryBytes: number } };
  };
  assert.equal(ttJson.fuzz.limits.timeoutMs, 25);
  assert.equal(ttJson.fuzz.timeouts, 1);
  assert.ok(elapsedMs < 3000, `tight 25ms wasm fuzz took ${String(Math.round(elapsedMs))} ms`);

  // 3. Tight --cpu-ms 20 must also tighten the interpreter timeoutMs to 20.
  const tightCpu = runCli([
    "fuzz", "--project", dir, "--invoke", "spin", "--iterations", "1", "--cpu-ms", "20", "--timeout-ms", "2000",
  ]);
  assert.equal(tightCpu.status, 0, tightCpu.stdout + tightCpu.stderr);
  const tcJson = parseOut(tightCpu) as {
    fuzz: { timeouts: number; limits: { timeoutMs: number } };
  };
  assert.equal(tcJson.fuzz.limits.timeoutMs, 20);
  assert.equal(tcJson.fuzz.timeouts, 1);

  // 4. Oversized limits must be clamped to the Wasm interpreter ceilings (5000 ms, 64 MiB).
  const clamped = runCli([
    "fuzz", "--project", dir, "--invoke", "ok", "--iterations", "1", "--timeout-ms", "999999", "--rss-bytes", "999999999",
  ]);
  assert.equal(clamped.status, 0, clamped.stdout + clamped.stderr);
  const clJson = parseOut(clamped) as {
    ok: boolean;
    fuzz: { limits: { timeoutMs: number; maxMemoryBytes: number } };
  };
  assert.equal(clJson.ok, true);
  assert.equal(clJson.fuzz.limits.timeoutMs, 5000);
  assert.equal(clJson.fuzz.limits.maxMemoryBytes, 64 * 1024 * 1024);
});

test("repro 9: zero verify and verify-elf re-verify placed catalog bundles instead of trusting digest match alone", () => {
  // Positive control: a project placing a statically verified catalog bundle passes zero verify.
  const okDir = fresh("zerolang-sec-cat-ok-");
  assert.equal(
    runCli([
      "create", okDir,
      "--range", "main:4096:128",
      "--range", "memchr:4224:128",
      "--leaf", "31 c0 c3",
    ]).status,
    0,
  );
  assert.equal(
    runCli([
      "catalog", "place", "--project", okDir, "--bundle", "catalog/core/memchr@0.0.0/x86_64", "--range", "memchr",
    ]).status,
    0,
  );
  const okVerify = runCli(["verify", "--project", okDir]);
  assert.equal(okVerify.status, 0, okVerify.stdout + okVerify.stderr);
  const okJson = parseOut(okVerify) as {
    ok: boolean;
    code: string;
    ranges: { range_id: string; kind: string; ok: boolean; code: string }[];
  };
  assert.equal(okJson.ok, true);
  assert.equal(okJson.code, "verified");
  assert.equal(okJson.ranges[1]?.kind, "catalog");
  assert.equal(okJson.ranges[1]?.ok, true);

  // Build a synthetic catalog bundle in a scratch catalog root whose manifest & bundle_digest
  // match exact OOB code.hex bytes, so digest-matching passes while static re-verification MUST fail closed.
  const fakeCatalogRoot = fresh("zerolang-sec-fake-cat-");
  const badBundleDir = join(fakeCatalogRoot, "core", "fmt_u64_hex@0.0.0");
  copyCatalogBundle(join(ROOT, "catalog", "core", "fmt_u64_hex@0.0.0", "x86_64"), badBundleDir);
  const oobHex = "0000: c6 87 00 00 01 00 30 ; mov byte [rdi+0x10000], 0x30\n0007: b8 01 00 00 00 ; mov eax, 1\n000c: c3 ; ret\n";
  writeFileSync(join(badBundleDir, "x86_64", "code.hex"), oobHex, "utf8");
  const badCode = readHexFile(join(badBundleDir, "x86_64", "code.hex"));
  const badContract = JSON.parse(readFileSync(join(badBundleDir, "contract.json"), "utf8")) as {
    id: string;
    version: string;
    code_bytes: number;
    code_sha256: string;
  };
  badContract.code_bytes = badCode.length;
  badContract.code_sha256 = "sha256:" + createHash("sha256").update(badCode).digest("hex");
  writeFileSync(join(badBundleDir, "contract.json"), JSON.stringify(badContract, null, 2) + "\n", "utf8");
  const badManifest = JSON.parse(readFileSync(join(badBundleDir, "manifest.json"), "utf8")) as {
    schema?: string;
    kind?: "routine";
    bundle_digest: string;
    files: Record<string, string>;
  };
  const manifestEntries: { path: string; sha256: string }[] = [];
  for (const relPath of Object.keys(badManifest.files)) {
    const raw = readFileSync(join(badBundleDir, relPath));
    const digest = "sha256:" + createHash("sha256").update(raw).digest("hex");
    badManifest.files[relPath] = digest;
    manifestEntries.push({ path: relPath, sha256: digest });
  }
  badManifest.bundle_digest = computeBundleDigest(
    manifestEntries,
    badManifest.schema === "zerolang-manifest-v2" ? badManifest.kind : undefined,
  );
  writeFileSync(join(badBundleDir, "manifest.json"), JSON.stringify(badManifest, null, 2) + "\n", "utf8");
  const fakeRegistry = createCatalogSnapshotRegistry(fakeCatalogRoot);

  // Negative 1: hand-placed catalog bundle refused by the verifier (illegal-memory-access)
  // with exact code.hex bytes and exact bundle_digest must fail closed under verifyProject (both default and --full).
  {
    const dir = fresh("zerolang-sec-cat-refused-");
    assert.equal(
      runCli([
        "create", dir,
        "--abi", "zerolang-simd-v1",
        "--range", "main:4096:128",
        "--range", "placed:4224:2048",
        "--leaf", "31 c0 c3",
      ]).status,
      0,
    );
    const app = Buffer.from(readFileSync(join(dir, "app")));
    badCode.copy(app, 4224);
    writeFileSync(join(dir, "app"), app);
    const proj = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
      ranges: { used_length: number; catalog?: { id: string; version: string; bundle_digest: string } }[];
    };
    proj.ranges[1]!.used_length = badCode.length;
    proj.ranges[1]!.catalog = {
      id: badContract.id,
      version: badContract.version,
      bundle_digest: badManifest.bundle_digest,
    };
    writeFileSync(join(dir, "project.json"), JSON.stringify(proj, null, 2) + "\n");

    for (const full of [false, true]) {
      const report = verifyProject({ projectDir: dir, verifierVersion: "test", full, catalogRegistry: fakeRegistry });
      assert.equal(report.ok, false, `synthetic refused bundle (full=${String(full)}) must fail closed`);
      assert.equal(report.code, "illegal-memory-access");
      const placed = report.ranges[1];
      assert.equal(placed?.range_id, "placed");
      assert.equal(placed?.kind, "catalog");
      assert.equal(placed?.ok, false);
      assert.equal(placed?.code, "illegal-memory-access");
      assert.equal(typeof placed?.offset, "number");
    }
  }

  // Negative 2: ELF64 project placing a verifier-refused catalog bundle with exact bytes and
  // bundle_digest must fail closed under both verifyProject and verifyElfAgainstProject.
  const elfDir = fresh("zerolang-sec-cat-elf-");
  assert.equal(runCli(["new", elfDir, "--template", "elf64-pie-cet"]).status, 0);
  const elfProj = JSON.parse(readFileSync(join(elfDir, "project.json"), "utf8")) as {
    abi: string;
    ranges: {
      range_id: string;
      file_offset: number;
      capacity: number;
      used_length: number;
      allowed_edges: number[];
      catalog?: { id: string; version: string; bundle_digest: string };
    }[];
  };
  elfProj.abi = "zerolang-simd-v1";
  const firstRange = elfProj.ranges[0]!;
  firstRange.capacity = 256;
  const elfApp = Buffer.from(readFileSync(join(elfDir, "app")));
  elfApp.fill(0xcc, firstRange.file_offset, firstRange.file_offset + firstRange.capacity);
  badCode.copy(elfApp, firstRange.file_offset);
  writeFileSync(join(elfDir, "app"), elfApp);
  firstRange.used_length = badCode.length;
  firstRange.catalog = {
    id: badContract.id,
    version: badContract.version,
    bundle_digest: badManifest.bundle_digest,
  };
  writeFileSync(join(elfDir, "project.json"), JSON.stringify(elfProj, null, 2) + "\n");

  const elfVerify = verifyProject({ projectDir: elfDir, verifierVersion: "test", catalogRegistry: fakeRegistry });
  assert.equal(elfVerify.ok, false);
  assert.equal(elfVerify.code, "illegal-memory-access");

  const elfBytes = Array.from(readFileSync(join(elfDir, "app")));
  const elfVerifyElf = verifyElfAgainstProject(elfBytes, elfDir, { catalogRegistry: fakeRegistry });
  assert.equal(elfVerifyElf.status, "project");
  if (elfVerifyElf.status === "project") {
    assert.equal(elfVerifyElf.code, "illegal-memory-access");
  }
});
