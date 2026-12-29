import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  MAX_CATALOG_PLACEMENTS,
  findOverlappingCallTargets,
  placementTargets,
  readBundle,
} from "../src/catalog/place.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { archById } from "../src/arch/descriptor.ts";
import { resolveProjectRangeVa, verifyElf } from "../src/verify/elf.ts";
import { buildProjectCoverageMap } from "../src/coverage/map.ts";
import { loadProject } from "../src/project/project.ts";
import { readEvaluatorKey } from "../src/receipt/key.ts";
import { digestBytes, digestText, sealReceipt } from "../src/receipt/receipt.ts";
import { commitRevision } from "../src/store/store.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const res =
    zeroBin !== undefined && zeroBin.length > 0
      ? spawnSync(zeroBin, args, { cwd: ROOT, encoding: "utf8" })
      : spawnSync(process.execPath, [CLI, ...args], { cwd: ROOT, encoding: "utf8" });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function u16le(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff];
}

function u32le(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function u64le(lo: number, hi: number = 0): number[] {
  return [...u32le(lo), ...u32le(hi)];
}

test("projects support data ranges for ELF headers, large module ranges, project-range, and project-syscalls end-to-end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-elf-"));
  const projDir = join(dir, "app");
  try {
    // 1. Create a module-ABI project with a data range for the ELF64 header, a 4096 B code range (> 128 B leaf cap),
    //    and file-I/O allowed_syscalls — all via CLI with zero manual project.json editing!
    const createRes = runCli([
      "create", projDir,
      "--abi", "zerolang-module-v1",
      "--range", "elf_hdr:0:232:data",
      "--range", "entry:4096:4096",
      "--leaf", "31 c0 c3",
      "--allow-syscalls", "openat,read,write,close,exit_group",
    ]);
    assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);

    const pJson = JSON.parse(readFileSync(join(projDir, "project.json"), "utf8")) as {
      abi: string;
      allowed_syscalls: string[];
      ranges: Array<{ range_id: string; kind?: string; capacity: number; file_offset: number }>;
    };
    assert.equal(pJson.abi, "zerolang-module-v1");
    assert.deepEqual(pJson.allowed_syscalls, ["openat", "read", "write", "close", "exit_group"]);
    assert.equal(pJson.ranges[0]?.kind, "data");
    assert.equal(pJson.ranges[1]?.capacity, 4096);

    // 2. Add a second data range (`rodata`) and a second code range (`helper`) via `zero project-range`
    const addRo = runCli([
      "project-range", "--project", projDir,
      "--add", "rodata", "--offset", "256", "--capacity", "512", "--kind", "data",
    ]);
    assert.equal(addRo.status, 0, addRo.stdout + addRo.stderr);

    const addHelper = runCli([
      "project-range", "--project", projDir,
      "--add", "helper", "--offset", "8192", "--capacity", "1024", "--kind", "code",
    ]);
    assert.equal(addHelper.status, 0, addHelper.stdout + addHelper.stderr);

    // 3. Update allowed_syscalls via `zero project-syscalls` (`elf-static` and explicit list)
    const setStatic = runCli(["project-syscalls", "--project", projDir, "--allow-syscalls", "elf-static"]);
    assert.equal(setStatic.status, 0, setStatic.stdout + setStatic.stderr);
    assert.ok((JSON.parse(setStatic.stdout) as { allowed_syscalls: string[] }).allowed_syscalls.includes("openat"));

    const setExit = runCli(["project-syscalls", "--project", projDir, "--allow-syscalls", "exit_group"]);
    assert.equal(setExit.status, 0, setExit.stdout + setExit.stderr);

    // 4. Write a real standalone ELF64 image (RO segment [0, 320) with non-header rodata at 256 + RX code at 0x1000) and verify!
    const code = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]; // mov eax, 231; xor edi, edi; syscall
    const codeOff = 0x1000;
    const vaddrBase = 0x400000;
    const headerBytes = 64 + 56 * 3;
    const roSegBytes = 320;
    const elfBytes = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(62), ...u32le(1),
      ...u64le(vaddrBase + codeOff), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(3), ...u16le(0), ...u16le(0), ...u16le(0),
      // PT_LOAD 0: PF_R header + rodata (at 0x0, size 320)
      ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(vaddrBase), ...u64le(vaddrBase),
      ...u64le(roSegBytes), ...u64le(roSegBytes), ...u64le(0x1000),
      // PT_LOAD 1: PF_R|PF_X code (at 0x1000, size 9)
      ...u32le(1), ...u32le(5), ...u64le(codeOff), ...u64le(vaddrBase + codeOff), ...u64le(vaddrBase + codeOff),
      ...u64le(code.length), ...u64le(code.length), ...u64le(0x1000),
      // PT_GNU_STACK (NX)
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ...new Array<number>(codeOff - headerBytes).fill(0),
      ...code,
    ];
    // Standalone ELF layout with non-header rodata data range + entry code
    const cleanProj = join(dir, "elf-proj");
    const c2 = runCli([
      "create", cleanProj,
      "--abi", "zerolang-module-v1",
      "--range", "rodata:256:64:data",
      "--range", `entry:${String(codeOff)}:${String(code.length)}`,
      "--leaf", "31 c0 c3",
      "--allow-syscalls", "exit_group",
    ]);
    assert.equal(c2.status, 0, c2.stdout + c2.stderr);
    const p2 = JSON.parse(readFileSync(join(cleanProj, "project.json"), "utf8")) as {
      ranges: Array<{ range_id: string; used_length: number }>;
    };
    p2.ranges[1]!.used_length = code.length;
    writeFileSync(join(cleanProj, "project.json"), JSON.stringify(p2, null, 2) + "\n", "utf8");
    writeFileSync(join(cleanProj, "app"), Buffer.from(elfBytes));

    const verRes = runCli(["verify", "--project", cleanProj, "--layout", "standalone", "--no-compact"]);
    assert.equal(verRes.status, 0, verRes.stdout + verRes.stderr);
    const verObj = JSON.parse(verRes.stdout) as { ok: boolean; ranges: Array<{ range_id: string; kind: string; ok: boolean }> };
    assert.equal(verObj.ok, true);
    assert.equal(verObj.ranges[0]?.kind, "data");
    assert.equal(verObj.ranges[0]?.ok, true);
    assert.equal(verObj.ranges[1]?.kind, "authored");
    assert.equal(verObj.ranges[1]?.ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative controls: project-range and project-syscalls fail closed on overlap, cap overflow, forbidden syscalls, and bad data ranges", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-elf-neg-"));
  const projDir = join(dir, "app");
  try {
    const c = runCli(["create", projDir, "--range", "r0:0:64", "--leaf", "31 c0 c3"]);
    assert.equal(c.status, 0, c.stdout + c.stderr);

    // 1. Overlapping range refused
    assert.equal(
      runCli(["project-range", "--project", projDir, "--add", "r1", "--offset", "32", "--capacity", "32"]).status,
      1,
    );

    // 2. Code range exceeding leaf-v1 128 B cap refused
    assert.equal(
      runCli(["project-range", "--project", projDir, "--add", "big", "--offset", "64", "--capacity", "512", "--kind", "code"]).status,
      1,
    );

    // 3. Permanently forbidden syscall (`execve`) refused with exit 2
    assert.equal(
      runCli(["project-syscalls", "--project", projDir, "--allow-syscalls", "execve"]).status,
      2,
    );

    // 4. Clearing allowed_syscalls via `--allow-syscalls none` works cleanly
    const clr = runCli(["project-syscalls", "--project", projDir, "--allow-syscalls", "none"]);
    assert.equal(clr.status, 0, clr.stdout + clr.stderr);
    assert.deepEqual((JSON.parse(clr.stdout) as { allowed_syscalls: string[] }).allowed_syscalls, []);

    // 5. Oversized --allow-syscalls list (> 128 entries) fails closed with exit 2
    const huge = new Array<string>(130).fill("exit_group").join(",");
    assert.equal(runCli(["project-syscalls", "--project", projDir, "--allow-syscalls", huge]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("project-range publishes revisions for subsequent writes and receipts bind range kind against cache bypass", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-rev-"));
  try {
    const proj = join(dir, "p");
    const created = runCli([
      "create",
      proj,
      "--target",
      "linux-x86_64",
      "--abi",
      "zerolang-leaf-v1",
      "--range",
      "main:0:64",
      "--leaf",
      "b8 01 00 00 00 c3",
      "--no-compact",
    ]);
    assert.equal(created.status, 0, created.stdout + created.stderr);

    // 1. Add a data range extending `app` beyond 64 B -> must publish a revision
    const addData = runCli([
      "project-range",
      "--project",
      proj,
      "--add",
      "blob",
      "--offset",
      "64",
      "--capacity",
      "32",
      "--kind",
      "data",
      "--no-compact",
    ]);
    assert.equal(addData.status, 0, addData.stdout + addData.stderr);
    const addDataJson = JSON.parse(addData.stdout) as { revision: string | null };
    assert.ok(typeof addDataJson.revision === "string" && addDataJson.revision.length > 0);

    // 2. Subsequent `zero write` to `main` succeeds without `stale-base`
    const wr = runCli([
      "write",
      "--project",
      proj,
      "--range",
      "main",
      "--leaf",
      "b8 2a 00 00 00 c3",
      "--no-compact",
    ]);
    assert.equal(wr.status, 0, wr.stdout + wr.stderr);

    // 3. Flip recorded `blob` data range to code in project.json keeping identical offset/capacity/used_length/bytes:
    //    `verify` MUST NOT reuse the authenticated receipt cache (`cached: false`) and MUST fail on zero bytes.
    const pf = JSON.parse(readFileSync(join(proj, "project.json"), "utf8")) as {
      ranges: { range_id: string; kind?: string }[];
    };
    for (const r of pf.ranges) {
      if (r.range_id === "blob") delete r.kind;
    }
    writeFileSync(join(proj, "project.json"), JSON.stringify(pf, null, 2) + "\n", "utf8");

    const ver = runCli(["verify", "--project", proj, "--no-compact"]);
    assert.equal(ver.status, 1, "flipping recorded data range to code must fail verification");
    const rep = JSON.parse(ver.stdout) as { ranges: { range_id: string; ok: boolean; cached: boolean }[] };
    const blob = rep.ranges.find((r) => r.range_id === "blob");
    assert.ok(blob !== undefined);
    assert.equal(blob.cached, false, "recorded data range must never be served from verification cache as code");
    assert.equal(blob.ok, false, "unverified zero bytes flipped from data to code must fail verification");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: project-range checks accepted base bytes/metadata and statically verifies before publishing", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-sec1-"));
  try {
    // 1a. Tampering with live `app` bytes (injecting unverified syscall `0f 05`) must be refused with stale-base
    const pApp = join(dir, "tamper-app");
    assert.equal(
      runCli(["create", pApp, "--range", "main:0:64", "--leaf", "b8 01 00 00 00 c3"]).status,
      0,
    );
    const badApp = Buffer.from(readFileSync(join(pApp, "app")));
    badApp[0] = 0x0f;
    badApp[1] = 0x05;
    badApp[2] = 0xc3;
    writeFileSync(join(pApp, "app"), badApp);
    const rApp = runCli([
      "project-range", "--project", pApp,
      "--add", "pad", "--offset", "64", "--capacity", "32", "--kind", "data", "--no-compact",
    ]);
    assert.equal(rApp.status, 1, "tampered app must not be published by project-range");
    assert.equal((JSON.parse(rApp.stdout) as { code: string }).code, "stale-base");

    // 1b. Tampering with project.json range metadata (relabelling main to data) must be refused with receipt-untrusted
    const pMeta = join(dir, "tamper-meta");
    assert.equal(
      runCli(["create", pMeta, "--range", "main:0:64", "--leaf", "b8 01 00 00 00 c3"]).status,
      0,
    );
    const pf = JSON.parse(readFileSync(join(pMeta, "project.json"), "utf8")) as {
      ranges: Array<{ range_id: string; kind?: string }>;
    };
    pf.ranges[0]!.kind = "data";
    writeFileSync(join(pMeta, "project.json"), JSON.stringify(pf, null, 2) + "\n", "utf8");
    const rMeta = runCli([
      "project-range", "--project", pMeta,
      "--add", "pad", "--offset", "64", "--capacity", "32", "--kind", "data", "--no-compact",
    ]);
    assert.equal(rMeta.status, 1, "tampered project.json metadata must not be published by project-range");
    assert.equal((JSON.parse(rMeta.stdout) as { code: string }).code, "receipt-untrusted");

    // 1c. Tampering with intent.md must be refused with receipt-untrusted
    const pIntent = join(dir, "tamper-intent");
    assert.equal(
      runCli(["create", pIntent, "--range", "main:0:64", "--leaf", "b8 01 00 00 00 c3"]).status,
      0,
    );
    writeFileSync(join(pIntent, "intent.md"), "# Tampered intent\n", "utf8");
    const rIntent = runCli([
      "project-range", "--project", pIntent,
      "--add", "pad", "--offset", "64", "--capacity", "32", "--kind", "data", "--no-compact",
    ]);
    assert.equal(rIntent.status, 1, "tampered intent.md must not be published by project-range");
    assert.equal((JSON.parse(rIntent.stdout) as { code: string }).code, "receipt-untrusted");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: data ranges must be proven non-executable and relabelling is checked as an edit", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-sec2-"));
  try {
    // 2a. ELF64 data range overlapping a PF_X segment (or its executable page) must fail closed in verify and verify-elf
    const code = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]; // mov eax, 231; xor edi, edi; syscall
    const codeOff = 0x1000;
    const vaddrBase = 0x400000;
    const headerBytes = 64 + 56 * 3;
    const execSegSize = 32; // [0x1000, 0x1020): 9 bytes code + 23 bytes 0xCC trap padding
    const elfBytes = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(62), ...u32le(1),
      ...u64le(vaddrBase + codeOff), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(3), ...u16le(0), ...u16le(0), ...u16le(0),
      // PT_LOAD 0: PF_R header
      ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(vaddrBase), ...u64le(vaddrBase),
      ...u64le(headerBytes), ...u64le(headerBytes), ...u64le(0x1000),
      // PT_LOAD 1: PF_R|PF_X code
      ...u32le(1), ...u32le(5), ...u64le(codeOff), ...u64le(vaddrBase + codeOff), ...u64le(vaddrBase + codeOff),
      ...u64le(execSegSize), ...u64le(execSegSize), ...u64le(0x1000),
      // PT_GNU_STACK (NX)
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ...new Array<number>(codeOff - headerBytes).fill(0),
      ...code,
      ...new Array<number>(execSegSize - code.length).fill(0xcc),
    ];
    const pExecData = join(dir, "elf-exec-data");
    assert.equal(
      runCli([
        "create", pExecData,
        "--abi", "zerolang-module-v1",
        "--range", "rodata:256:64:data",
        "--range", `entry:${String(codeOff)}:${String(code.length)}`,
        "--range", `hidden_in_rx:${String(codeOff + 16)}:16:data`,
        "--leaf", "31 c0 c3",
        "--allow-syscalls", "exit_group",
      ]).status,
      0,
    );
    const pfExec = JSON.parse(readFileSync(join(pExecData, "project.json"), "utf8")) as {
      ranges: Array<{ range_id: string; used_length: number }>;
    };
    pfExec.ranges[1]!.used_length = code.length;
    writeFileSync(join(pExecData, "project.json"), JSON.stringify(pfExec, null, 2) + "\n", "utf8");
    writeFileSync(join(pExecData, "app"), Buffer.from(elfBytes));

    const vExec = runCli(["verify", "--project", pExecData, "--layout", "standalone", "--no-compact"]);
    assert.equal(vExec.status, 1, "data range overlapping PF_X segment must fail verify");
    assert.equal((JSON.parse(vExec.stdout) as { code: string }).code, "data-range-executable");

    const vElfExec = runCli(["verify-elf", "--elf", join(pExecData, "app"), "--project", pExecData, "--layout", "standalone"]);
    assert.equal(vElfExec.status, 1, "data range overlapping PF_X segment must fail verify-elf");
    assert.equal((JSON.parse(vElfExec.stdout) as { code: string }).code, "data-range-executable");

    // 2b. Non-ELF raw image cannot exclude bytes via kind: "data" in verify
    const pRaw = join(dir, "raw-data");
    assert.equal(
      runCli(["create", pRaw, "--range", "main:0:64", "--leaf", "b8 01 00 00 00 c3"]).status,
      0,
    );
    assert.equal(
      runCli(["project-range", "--project", pRaw, "--add", "blob", "--offset", "64", "--capacity", "32", "--kind", "data"]).status,
      0,
    );
    const vRaw = runCli(["verify", "--project", pRaw, "--no-compact"]);
    assert.equal(vRaw.status, 1, "non-ELF image with data range must fail closed in verify");
    assert.equal((JSON.parse(vRaw.stdout) as { code: string }).code, "data-range-unproved");

    // 2c. Editing a non-ELF data range to hold unverified non-zero bytes (0f 05) must fail closed
    const eRaw = runCli([
      "edit", "--project", pRaw,
      "--range", "blob", "--offset", "0",
      "--expected", "00 00", "--new", "0f 05",
      "--no-compact",
    ]);
    assert.equal(eRaw.status, 1, "editing non-zero bytes into non-ELF data range must fail closed");
    assert.equal((JSON.parse(eRaw.stdout) as { code: string }).code, "data-range-unproved");

    // 2d. Relabelling an executable range to data must invalidate cache and fail verify + edit
    const pRelabel = join(dir, "relabel-exec");
    assert.equal(
      runCli(["create", pRelabel, "--range", "main:0:64", "--range", "helper:64:64", "--leaf", "b8 01 00 00 00 c3"]).status,
      0,
    );
    const pfRel = JSON.parse(readFileSync(join(pRelabel, "project.json"), "utf8")) as {
      ranges: Array<{ range_id: string; kind?: string }>;
    };
    pfRel.ranges[0]!.kind = "data";
    writeFileSync(join(pRelabel, "project.json"), JSON.stringify(pfRel, null, 2) + "\n", "utf8");
    const vRel = runCli(["verify", "--project", pRelabel, "--no-compact"]);
    assert.equal(vRel.status, 1, "relabelling executable range to data must fail verify");
    const vRelObj = JSON.parse(vRel.stdout) as { ok: boolean; ranges: Array<{ range_id: string; ok: boolean; cached: boolean }> };
    assert.equal(vRelObj.ok, false);
    assert.equal(vRelObj.ranges.find((r) => r.range_id === "helper")?.cached, false, "relabelling must invalidate verification cache");

    // 2e. Creating a project with only data ranges must fail closed
    const pOnlyData = join(dir, "only-data");
    const cOnlyData = runCli(["create", pOnlyData, "--range", "blob:0:64:data", "--leaf", "31 c0 c3"]);
    assert.notEqual(cOnlyData.status, 0, "create with no code range must be refused");

    // 2f. Adding a data range over an existing ELF header must NOT zero the header bytes:
    //     - on an authenticated `elf64-pie` project, header bytes are preserved so the image cannot be
    //       corrupted into a non-ELF revision (refused cleanly without modifying `app` or `project.json`);
    //     - on a standalone single-segment ELF where page 0 is PF_X, verifyElf refuses `data-range-executable`
    //       and leaves the ELF header untouched on disk;
    //     - on a standalone RO-header ELF (page 0 PF_R, code at 0x1000, no revision store), project-range
    //       succeeds and keeps `\x7fELF` intact.
    const pElfPie = join(dir, "elf-hdr-pie");
    assert.equal(runCli(["new", pElfPie, "--template", "elf64-pie"]).status, 0);
    const beforePieBytes = readFileSync(join(pElfPie, "app"));
    const beforePieJson = readFileSync(join(pElfPie, "project.json"), "utf8");
    assert.equal(beforePieBytes[0], 0x7f);
    assert.equal(beforePieBytes[1], 0x45);
    const addHdrPie = runCli([
      "project-range", "--project", pElfPie,
      "--add", "elf_hdr", "--offset", "0", "--capacity", "64", "--kind", "data", "--no-compact",
    ]);
    assert.equal(addHdrPie.status, 1, "adding a data range over an authenticated ELF header must not corrupt or republish it");
    const afterPieBytes = readFileSync(join(pElfPie, "app"));
    assert.deepEqual(afterPieBytes, beforePieBytes, "project-range --kind data must preserve existing ELF header bytes");
    assert.equal(readFileSync(join(pElfPie, "project.json"), "utf8"), beforePieJson, "project.json must roll back cleanly");
    const verPie = runCli(["verify-elf", "--elf", join(pElfPie, "app"), "--project", pElfPie]);
    assert.equal(verPie.status, 0, verPie.stdout + verPie.stderr);

    const pElfHdrRo = join(dir, "elf-hdr-ro");
    const roCode = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05];
    const roCodeOff = 0x1000;
    const roVaddr = 0x400000;
    const roHdrBytes = 64 + 56 * 3;
    const roElf = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(62), ...u32le(1),
      ...u64le(roVaddr + roCodeOff), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(3), ...u16le(0), ...u16le(0), ...u16le(0),
      ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(roVaddr), ...u64le(roVaddr),
      ...u64le(roHdrBytes), ...u64le(roHdrBytes), ...u64le(0x1000),
      ...u32le(1), ...u32le(5), ...u64le(roCodeOff), ...u64le(roVaddr + roCodeOff), ...u64le(roVaddr + roCodeOff),
      ...u64le(roCode.length), ...u64le(roCode.length), ...u64le(0x1000),
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ...new Array<number>(roCodeOff - roHdrBytes).fill(0),
      ...roCode,
    ];
    assert.equal(
      runCli([
        "create", pElfHdrRo,
        "--abi", "zerolang-module-v1",
        "--range", `entry:${String(roCodeOff)}:${String(roCode.length)}`,
        "--leaf", "31 c0 c3",
        "--allow-syscalls", "exit_group",
      ]).status,
      0,
    );
    const pfRo = JSON.parse(readFileSync(join(pElfHdrRo, "project.json"), "utf8")) as {
      ranges: Array<{ range_id: string; used_length: number }>;
    };
    pfRo.ranges[0]!.used_length = roCode.length;
    writeFileSync(join(pElfHdrRo, "project.json"), JSON.stringify(pfRo, null, 2) + "\n", "utf8");
    writeFileSync(join(pElfHdrRo, "app"), Buffer.from(roElf));
    rmSync(join(pElfHdrRo, "current.json"), { force: true });
    rmSync(join(pElfHdrRo, "revisions"), { recursive: true, force: true });
    const addHdrRo = runCli([
      "project-range", "--project", pElfHdrRo,
      "--add", "elf_hdr", "--offset", "0", "--capacity", String(roHdrBytes), "--kind", "data", "--no-compact",
    ]);
    assert.equal(addHdrRo.status, 1, "data range overlapping ELF64 header/program headers must be refused");
    assert.equal((JSON.parse(addHdrRo.stdout) as { code: string }).code, "data-range-elf-header");

    // Overlapping ONLY the program header table (`[64, roHdrBytes)`) must also be refused
    const addPhtRo = runCli([
      "project-range", "--project", pElfHdrRo,
      "--add", "elf_pht", "--offset", "64", "--capacity", "56", "--kind", "data", "--no-compact",
    ]);
    assert.equal(addPhtRo.status, 1, "data range overlapping ELF64 program header table must be refused");
    assert.equal((JSON.parse(addPhtRo.stdout) as { code: string }).code, "data-range-elf-header");

    // A data range strictly AFTER the ELF/program headers and strictly OUTSIDE executable PT_LOAD pages succeeds
    // and preserves ELF magic intact
    const addSafeRo = runCli([
      "project-range", "--project", pElfHdrRo,
      "--add", "rodata_blob", "--offset", "512", "--capacity", "64", "--kind", "data", "--no-compact",
    ]);
    assert.equal(addSafeRo.status, 0, addSafeRo.stdout + addSafeRo.stderr);
    const afterRoBytes = readFileSync(join(pElfHdrRo, "app"));
    assert.equal(afterRoBytes[0], 0x7f, "ELF magic byte 0 must be preserved");
    assert.equal(afterRoBytes[1], 0x45, "ELF magic byte 1 must be preserved");
    assert.equal(afterRoBytes[2], 0x4c, "ELF magic byte 2 must be preserved");
    assert.equal(afterRoBytes[3], 0x46, "ELF magic byte 3 must be preserved");

    const pElfHdrExec = join(dir, "elf-hdr-exec");
    const execCode = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05];
    const execCodeOff = 0x100;
    const execVaddr = 0x400000;
    const execHdrBytes = 64 + 56 * 2;
    const execElf = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(62), ...u32le(1),
      ...u64le(execVaddr + execCodeOff), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(2), ...u16le(0), ...u16le(0), ...u16le(0),
      // Single PT_LOAD PF_R|PF_X covering [0, execCodeOff + execCode.length)
      ...u32le(1), ...u32le(5), ...u64le(0), ...u64le(execVaddr), ...u64le(execVaddr),
      ...u64le(execCodeOff + execCode.length), ...u64le(execCodeOff + execCode.length), ...u64le(0x1000),
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ...new Array<number>(execCodeOff - execHdrBytes).fill(0),
      ...execCode,
    ];
    assert.equal(
      runCli([
        "create", pElfHdrExec,
        "--abi", "zerolang-module-v1",
        "--range", `entry:${String(execCodeOff)}:${String(execCode.length)}`,
        "--leaf", "31 c0 c3",
        "--allow-syscalls", "exit_group",
      ]).status,
      0,
    );
    const pfExecHdr = JSON.parse(readFileSync(join(pElfHdrExec, "project.json"), "utf8")) as {
      ranges: Array<{ range_id: string; used_length: number }>;
    };
    pfExecHdr.ranges[0]!.used_length = execCode.length;
    writeFileSync(join(pElfHdrExec, "project.json"), JSON.stringify(pfExecHdr, null, 2) + "\n", "utf8");
    writeFileSync(join(pElfHdrExec, "app"), Buffer.from(execElf));
    rmSync(join(pElfHdrExec, "current.json"), { force: true });
    rmSync(join(pElfHdrExec, "revisions"), { recursive: true, force: true });
    const addHdrExec = runCli([
      "project-range", "--project", pElfHdrExec,
      "--add", "elf_hdr", "--offset", "0", "--capacity", "64", "--kind", "data", "--no-compact",
    ]);
    assert.equal(addHdrExec.status, 1, "adding a data range over an executable ELF header page must be refused");
    assert.equal((JSON.parse(addHdrExec.stdout) as { code: string }).code, "data-range-executable");
    const afterExecBytes = readFileSync(join(pElfHdrExec, "app"));
    assert.equal(afterExecBytes[0], 0x7f, "ELF magic byte 0 must remain intact");
    assert.equal(afterExecBytes[1], 0x45, "ELF magic byte 1 must remain intact");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: ELF per-range call verification resolves caller and catalog targets by PT_LOAD vaddr, not file offset", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-vabias-"));
  try {
    const roBundle = readBundle(join(ROOT, "catalog", "core", "find_byte@0.0.0", "x86_64"));
    const rwBundle = readBundle(join(ROOT, "catalog", "core", "memset@0.0.0", "x86_64"));
    assert.equal(roBundle.ok, true);
    assert.equal(rwBundle.ok, true);
    if (!roBundle.ok || !rwBundle.ok) return;

    // Build an ELF64 with THREE executable PT_LOAD segments at DIFFERENT load biases:
    //   PT_LOAD 0 (PF_R):   file [0, 344)       -> VA 0x400000
    //   PT_LOAD 1 (PF_R|X): file [0x1000, +32)  -> VA 0x401000 (bias 0x400000) — caller
    //   PT_LOAD 2 (PF_R|X): file [0x2000, +len) -> VA 0x403000 (bias 0x401000) — ro_callee (core/find_byte)
    //   PT_LOAD 3 (PF_R|X): file [0x3000, +len) -> VA 0x402000 (bias 0x3ff000) — rw_callee (core/memset)
    // A caller at file offset 0x1000 (VA 0x401000) doing `mov edx, 0x41; call +0x1000; ret`:
    //   - By file offset: 0x1000 + 0x1000 = 0x2000 (ro_callee: read-only find_byte!)
    //   - By runtime VA:  0x401000 + 0x1000 = 0x402000 (rw_callee: memory-writing memset handed read-only buf!)
    const callerOff = 0x1000;
    const roOff = 0x2000;
    const rwOff = 0x3000;
    const callerVa = 0x401000;
    const roVa = 0x403000;
    const rwVa = 0x402000;
    const buildMultiBiasElf = (callerBytes: number[]): Buffer => {
      const phnum = 5; // 1 RO + 3 RX + 1 PT_GNU_STACK
      const hdrBytes = 64 + 56 * phnum;
      const totalSize = rwOff + rwBundle.bytes.length;
      const buf = Buffer.alloc(totalSize, 0);
      const hdr = [
        0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ...u16le(2), ...u16le(62), ...u32le(1),
        ...u64le(callerVa), ...u64le(64), ...u64le(0), ...u32le(0),
        ...u16le(64), ...u16le(56), ...u16le(phnum), ...u16le(0), ...u16le(0), ...u16le(0),
        // PT_LOAD 0: PF_R headers
        ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(0x400000), ...u64le(0x400000),
        ...u64le(hdrBytes), ...u64le(hdrBytes), ...u64le(0x1000),
        // PT_LOAD 1: PF_R|X caller (bias 0x400000)
        ...u32le(1), ...u32le(5), ...u64le(callerOff), ...u64le(callerVa), ...u64le(callerVa),
        ...u64le(callerBytes.length), ...u64le(callerBytes.length), ...u64le(0x1000),
        // PT_LOAD 2: PF_R|X ro_callee at file 0x2000 -> VA 0x403000 (bias 0x401000)
        ...u32le(1), ...u32le(5), ...u64le(roOff), ...u64le(roVa), ...u64le(roVa),
        ...u64le(roBundle.bytes.length), ...u64le(roBundle.bytes.length), ...u64le(0x1000),
        // PT_LOAD 3: PF_R|X rw_callee at file 0x3000 -> VA 0x402000 (bias 0x3ff000)
        ...u32le(1), ...u32le(5), ...u64le(rwOff), ...u64le(rwVa), ...u64le(rwVa),
        ...u64le(rwBundle.bytes.length), ...u64le(rwBundle.bytes.length), ...u64le(0x1000),
        // PT_GNU_STACK (NX)
        ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ];
      Buffer.from(hdr).copy(buf, 0);
      Buffer.from(callerBytes).copy(buf, callerOff);
      Buffer.from(roBundle.bytes).copy(buf, roOff);
      Buffer.from(rwBundle.bytes).copy(buf, rwOff);
      return buf;
    };

    // Call instruction: `ba 41 00 00 00` (mov edx, 0x41; 5 B), `e8 <rel32>` (5 B, nextIp = 10), `c3` (ret)
    // Negative case: call delta +0x1000 (rel32 = 0x1000 - 10 = 0x0ff6) -> file offset hits ro_callee (0x2000),
    // but runtime VA hits rw_callee (0x402000, memset) with read-only leaf input buffer `rdi` -> MUST REFUSE!
    const badCaller = [0xba, 0x41, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0xc3];
    // Positive case: call delta +0x2000 (rel32 = 0x2000 - 10 = 0x1ff6) -> runtime VA hits ro_callee (0x403000, find_byte) -> MUST PASS!
    const goodCaller = [0xba, 0x41, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x1f, 0x00, 0x00, 0xc3];

    const proj = join(dir, "va-bias-proj");
    assert.equal(
      runCli([
        "create", proj,
        "--abi", "zerolang-leaf-v1",
        "--range", `caller:${String(callerOff)}:${String(badCaller.length)}`,
        "--range", `ro_callee:${String(roOff)}:${String(roBundle.bytes.length)}`,
        "--range", `rw_callee:${String(rwOff)}:${String(rwBundle.bytes.length)}`,
        "--leaf", "31 c0 c3",
      ]).status,
      0,
    );
    const pf = JSON.parse(readFileSync(join(proj, "project.json"), "utf8")) as {
      ranges: Array<{
        range_id: string;
        used_length: number;
        catalog?: { id: string; version: string; bundle_digest: string };
      }>;
    };
    pf.ranges[0]!.used_length = badCaller.length;
    pf.ranges[1]!.used_length = roBundle.bytes.length;
    pf.ranges[1]!.catalog = { id: roBundle.id, version: roBundle.version, bundle_digest: roBundle.bundle_digest };
    pf.ranges[2]!.used_length = rwBundle.bytes.length;
    pf.ranges[2]!.catalog = { id: rwBundle.id, version: rwBundle.version, bundle_digest: rwBundle.bundle_digest };
    writeFileSync(join(proj, "project.json"), JSON.stringify(pf, null, 2) + "\n", "utf8");
    rmSync(join(proj, "current.json"), { force: true });
    rmSync(join(proj, "revisions"), { recursive: true, force: true });

    // Negative: file-offset-targeted call lands on rw_callee (memset) at runtime VA -> MUST BE REFUSED!
    writeFileSync(join(proj, "app"), buildMultiBiasElf(badCaller));
    const negRes = runCli(["verify", "--project", proj, "--layout", "standalone", "--no-compact"]);
    assert.equal(negRes.status, 1, "call targeting ro_callee by file offset but rw_callee by VA must be refused");
    const negObj = JSON.parse(negRes.stdout) as { ok: boolean; ranges: Array<{ range_id: string; ok: boolean; code: string }> };
    assert.equal(negObj.ok, false);
    const callerNeg = negObj.ranges.find((r) => r.range_id === "caller");
    assert.equal(callerNeg?.ok, false, "caller range must fail when VA lands on memory-writing memset with RO buf");

    // Positive: VA-targeted call lands on ro_callee (find_byte at VA 0x403000) -> MUST PASS!
    writeFileSync(join(proj, "app"), buildMultiBiasElf(goodCaller));
    const posRes = runCli(["verify", "--project", proj, "--layout", "standalone", "--no-compact"]);
    assert.equal(posRes.status, 0, posRes.stdout + posRes.stderr);
    assert.equal((JSON.parse(posRes.stdout) as { ok: boolean }).ok, true);

    // Ambiguous overlapping executable PT_LOAD mappings fail closed in resolveProjectRangeVa
    const overlapElf = Array.from(buildMultiBiasElf(goodCaller));
    // Overwrite PT_LOAD 3 vaddr (at offset 64 + 3*56 + 16 = 248) to collide with PT_LOAD 2 vaddr (0x403000)
    const collidingVa = u64le(roVa);
    for (let k = 0; k < 8; k++) overlapElf[64 + 3 * 56 + 16 + k] = collidingVa[k] as number;
    const ambig = resolveProjectRangeVa(overlapElf, callerOff, goodCaller.length);
    assert.equal(ambig.ok, false);
    if (ambig.ok === false) assert.equal(ambig.code, "elf-range-ambiguous");

    // Review regression (`src/coverage/map.ts`): a valid ELF project with a `data` range
    // maps cleanly under `zero coverage` without attempting to decode the data range as code.
    const covProj = join(dir, "elf-data-cov");
    const covCode = [0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 42; ret
    const covData = [0xde, 0xad, 0xbe, 0xef, 0xff, 0xff, 0x06, 0x07]; // non-instruction data bytes
    const covCodeOff = 0x1000;
    const covDataOff = 0x2000;
    const covHdr = 64 + 56 * 3;
    const covElf = new Array<number>(covDataOff + covData.length).fill(0);
    const covHeaderBytes = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(62), ...u32le(1),
      ...u64le(0x401000), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(3), ...u16le(0), ...u16le(0), ...u16le(0),
      ...u32le(1), ...u32le(5), ...u64le(covCodeOff), ...u64le(0x401000), ...u64le(0x401000),
      ...u64le(covCode.length), ...u64le(covCode.length), ...u64le(0x1000),
      ...u32le(1), ...u32le(4), ...u64le(covDataOff), ...u64le(0x402000), ...u64le(0x402000),
      ...u64le(covData.length), ...u64le(covData.length), ...u64le(0x1000),
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
    ];
    for (let k = 0; k < covHeaderBytes.length; k++) covElf[k] = covHeaderBytes[k] as number;
    for (let k = 0; k < covCode.length; k++) covElf[covCodeOff + k] = covCode[k] as number;
    for (let k = 0; k < covData.length; k++) covElf[covDataOff + k] = covData[k] as number;
    assert.equal(covHdr, covHeaderBytes.length);
    assert.equal(
      runCli([
        "create", covProj,
        "--abi", "zerolang-module-v1",
        "--range", `entry:${String(covCodeOff)}:${String(covCode.length)}`,
        "--leaf", "b8 2a 00 00 00 c3",
      ]).status,
      0,
    );
    writeFileSync(join(covProj, "app"), Buffer.from(covElf));
    const covPf = JSON.parse(readFileSync(join(covProj, "project.json"), "utf8")) as {
      ranges: Array<Record<string, unknown>>;
    };
    covPf.ranges.push({
      range_id: "rodata_tbl",
      kind: "data",
      file_offset: covDataOff,
      capacity: covData.length,
      used_length: covData.length,
      allowed_edges: [],
      disallowed_opcodes: [],
    });
    writeFileSync(join(covProj, "project.json"), JSON.stringify(covPf, null, 2) + "\n", "utf8");
    rmSync(join(covProj, "current.json"), { force: true });
    rmSync(join(covProj, "revisions"), { recursive: true, force: true });
    const covLoaded = loadProject(covProj);
    assert.equal(covLoaded.ok, true);
    if (covLoaded.ok) {
      const covMapRes = buildProjectCoverageMap(covLoaded.project, { layout: "standalone" });
      assert.equal(covMapRes.ok, true, covMapRes.ok ? "" : `${covMapRes.code}: ${covMapRes.message}`);
      if (covMapRes.ok) {
        assert.deepEqual(
          covMapRes.map.routines.map((r) => r.range_id),
          ["entry"],
          "project coverage map must include only executable code ranges and skip data ranges",
        );
      }
    }

    // Security Review finding (a) [HIGH]: authenticated range cache MUST NOT short-circuit
    // ELF VA/call-layout validation when PT_LOAD load biases redirect a caller to a different
    // catalog routine (same caller bytes, file_offset, and digest).
    const goodElfBuf = buildMultiBiasElf(goodCaller);
    const swappedBiasElf = Array.from(goodElfBuf);
    // PT_LOAD 2 (ro_callee) is at phoff + 2*56 = 176; PT_LOAD 3 (rw_callee) is at phoff + 3*56 = 232.
    // Swap their vaddrs so the SAME `goodCaller` bytes now call `rw_callee` (memset)!
    const rwVaBytes = u64le(rwVa);
    const roVaBytes = u64le(roVa);
    for (let k = 0; k < 8; k++) {
      swappedBiasElf[64 + 2 * 56 + 16 + k] = rwVaBytes[k] as number;
      swappedBiasElf[64 + 2 * 56 + 24 + k] = rwVaBytes[k] as number;
      swappedBiasElf[64 + 3 * 56 + 16 + k] = roVaBytes[k] as number;
      swappedBiasElf[64 + 3 * 56 + 24 + k] = roVaBytes[k] as number;
    }
    const cacheProj = join(dir, "elf-call-cache-bypass");
    assert.equal(
      runCli([
        "create", cacheProj,
        "--abi", "zerolang-leaf-v1",
        "--range", `caller:${String(callerOff)}:${String(goodCaller.length)}`,
        "--range", `ro_callee:${String(roOff)}:${String(roBundle.bytes.length)}`,
        "--range", `rw_callee:${String(rwOff)}:${String(rwBundle.bytes.length)}`,
        "--leaf", "31 c0 c3",
      ]).status,
      0,
    );
    const cachePf = JSON.parse(readFileSync(join(cacheProj, "project.json"), "utf8")) as {
      ranges: Array<{
        range_id: string;
        file_offset: number;
        capacity: number;
        used_length: number;
        allowed_edges: number[];
        catalog?: { id: string; version: string; bundle_digest: string };
      }>;
    };
    cachePf.ranges[0]!.used_length = goodCaller.length;
    cachePf.ranges[1]!.used_length = roBundle.bytes.length;
    cachePf.ranges[1]!.catalog = { id: roBundle.id, version: roBundle.version, bundle_digest: roBundle.bundle_digest };
    cachePf.ranges[2]!.used_length = rwBundle.bytes.length;
    cachePf.ranges[2]!.catalog = { id: rwBundle.id, version: rwBundle.version, bundle_digest: rwBundle.bundle_digest };
    writeFileSync(join(cacheProj, "project.json"), JSON.stringify(cachePf, null, 2) + "\n", "utf8");
    writeFileSync(join(cacheProj, "app"), goodElfBuf);
    rmSync(join(cacheProj, "current.json"), { force: true });
    rmSync(join(cacheProj, "revisions"), { recursive: true, force: true });

    // Seal a real authenticated receipt for `goodCaller` + placed bundles using the real evaluator key!
    const evalKey = readEvaluatorKey();
    assert.ok(evalKey !== null, "expected evaluator key");
    const intentText = "# cache test\n";
    const testsText = "{\"cases\":[]}\n";
    const sealedGood = sealReceipt(
      {
        schema: "zerolang-receipt-v1",
        app_digest: digestBytes(Array.from(goodElfBuf)),
        intent_digest: digestText(intentText),
        tests_digest: digestText(testsText),
        parent_digest: null,
        verifier: { name: "zero", version: "0.0.0", profile: "zerolang-leaf-v1" },
        target: "linux-x86_64",
        abi: "zerolang-leaf-v1",
        envelope_digest: digestText("standalone"),
        results: { public: [], hidden: [] },
        ranges: [
          {
            range_id: "caller",
            file_offset: callerOff,
            image_relative_va: callerOff,
            capacity: goodCaller.length,
            used_length: goodCaller.length,
            digest: digestBytes(goodCaller),
            allowed_edges: [],
          },
          {
            range_id: "ro_callee",
            file_offset: roOff,
            image_relative_va: roOff,
            capacity: roBundle.bytes.length,
            used_length: roBundle.bytes.length,
            digest: digestBytes(roBundle.bytes),
            allowed_edges: [],
            bundle: { id: roBundle.id, version: roBundle.version, digest: roBundle.bundle_digest },
          },
          {
            range_id: "rw_callee",
            file_offset: rwOff,
            image_relative_va: rwOff,
            capacity: rwBundle.bytes.length,
            used_length: rwBundle.bytes.length,
            digest: digestBytes(rwBundle.bytes),
            allowed_edges: [],
            bundle: { id: rwBundle.id, version: rwBundle.version, digest: rwBundle.bundle_digest },
          },
        ],
      },
      evalKey,
    );
    const committed = commitRevision(cacheProj, {
      expectedBase: null,
      app: Array.from(goodElfBuf),
      sealed: sealedGood,
      intent: intentText,
      tests: testsText,
    });
    assert.equal(committed.ok, true);

    // Overwrite `app` with swapped PT_LOAD biases while leaving the authenticated receipt and
    // `caller` range bytes/offset/digest completely unchanged -> MUST NOT return a cached PASS!
    writeFileSync(join(cacheProj, "app"), Buffer.from(swappedBiasElf));
    const swappedRes = runCli(["verify", "--project", cacheProj, "--layout", "standalone", "--no-compact"]);
    assert.notEqual(
      swappedRes.status,
      0,
      "swapped ELF PT_LOAD biases redirecting caller to memory-writing catalog routine must NOT get a cached PASS",
    );
    const swappedJson = JSON.parse(swappedRes.stdout) as { ok: boolean; ranges: Array<{ range_id: string; cached: boolean; ok: boolean }> };
    assert.equal(swappedJson.ok, false);
    const swappedCallerSummary = swappedJson.ranges.find((r) => r.range_id === "caller");
    assert.ok(swappedCallerSummary !== undefined);
    assert.equal(swappedCallerSummary.cached, false, "caller must not be served from cache when catalog targets exist");
    assert.equal(swappedCallerSummary.ok, false);

    // Security Review finding (b) [MEDIUM]: raw (non-ELF) images have no segment permissions proving
    // a `kind: "data"` range is non-executable, so `buildProjectCoverageMap` MUST count every range as code!
    const rawCovProj = join(dir, "raw-data-cov");
    assert.equal(
      runCli([
        "create", rawCovProj,
        "--abi", "zerolang-module-v1",
        "--range", "entry:0:16",
        "--leaf", "b8 01 00 00 00 c3",
      ]).status,
      0,
    );
    const rawPf = JSON.parse(readFileSync(join(rawCovProj, "project.json"), "utf8")) as {
      ranges: Array<Record<string, unknown>>;
    };
    const rawApp = Array.from(readFileSync(join(rawCovProj, "app")));
    while (rawApp.length < 32) rawApp.push(0xcc);
    const helperBytes = [0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 2; ret
    for (let k = 0; k < helperBytes.length; k++) rawApp[16 + k] = helperBytes[k] as number;
    writeFileSync(join(rawCovProj, "app"), Buffer.from(rawApp));
    rawPf.ranges.push({
      range_id: "untested_code_as_data",
      kind: "data",
      file_offset: 16,
      capacity: 16,
      used_length: helperBytes.length,
      allowed_edges: [],
      disallowed_opcodes: [],
    });
    writeFileSync(join(rawCovProj, "project.json"), JSON.stringify(rawPf, null, 2) + "\n", "utf8");
    const rawLoaded = loadProject(rawCovProj);
    assert.equal(rawLoaded.ok, true);
    if (rawLoaded.ok) {
      const rawMapRes = buildProjectCoverageMap(rawLoaded.project);
      assert.equal(rawMapRes.ok, true, rawMapRes.ok ? "" : `${rawMapRes.code}: ${rawMapRes.message}`);
      if (rawMapRes.ok) {
        assert.deepEqual(
          rawMapRes.map.routines.map((r) => r.range_id),
          ["entry", "untested_code_as_data"],
          "raw non-ELF images must count ranges labeled kind:data as code in the coverage map",
        );
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: placementTargets and verifyProject bound catalog placement count and check VA overlaps in O(n log n)", () => {
  const roBundle = readBundle(join(ROOT, "catalog", "core", "find_byte@0.0.0", "x86_64"));
  assert.equal(roBundle.ok, true);
  if (!roBundle.ok) return;

  // 1. Over-cap catalog placements (MAX_CATALOG_PLACEMENTS + 500) fail closed immediately in O(n)
  const overCapCount = MAX_CATALOG_PLACEMENTS + 500;
  const dummyApp = new Array<number>(64).fill(0x90);
  const overCapRanges = [];
  for (let i = 0; i < overCapCount; i++) {
    overCapRanges.push({
      range_id: `p_${String(i)}`,
      file_offset: i * 16,
      capacity: 16,
      used_length: 16,
      allowed_edges: [] as number[],
      catalog: {
        id: roBundle.contract.id,
        version: roBundle.contract.version,
        bundle_digest: roBundle.bundle_digest,
      },
    });
  }
  const t0 = Date.now();
  const capRes = placementTargets(dummyApp, overCapRanges);
  const capMs = Date.now() - t0;
  assert.equal(capRes.ok, false, "over-cap placements must fail closed");
  if (!capRes.ok) {
    assert.equal(capRes.code, "capacity-overflow");
  }
  assert.ok(capMs < 2000, `over-cap placement check must fail quickly, took ${String(capMs)}ms`);

  // 2. O(n log n) sorted interval sweep handles 4000 non-overlapping placements rapidly and catches 1 overlap
  const sweepCount = 4000;
  const targets = [];
  for (let i = sweepCount - 1; i >= 0; i--) {
    targets.push({
      rangeId: `t_${String(i)}`,
      entryVa: 0x400000 + i * 64,
      allowedOffsets: [0],
      contract: roBundle.contract,
      callees: [] as never[],
    });
  }
  const t1 = Date.now();
  const cleanSweep = findOverlappingCallTargets(targets);
  const sweepMs = Date.now() - t1;
  assert.equal(cleanSweep.firstOverlap, null, "4000 disjoint targets must have no overlap");
  assert.equal(cleanSweep.overlappingIndices.size, 0);
  assert.ok(sweepMs < 2000, `4000-target overlap sweep must complete quickly in O(n log n), took ${String(sweepMs)}ms`);

  // Insert one overlapping target in the middle of the 4000 targets
  targets.push({
    rangeId: "t_overlap",
    entryVa: 0x400000 + 2000 * 64 + 4,
    allowedOffsets: [0],
    contract: roBundle.contract,
    callees: [] as never[],
  });
  const dirtySweep = findOverlappingCallTargets(targets);
  assert.notEqual(dirtySweep.firstOverlap, null, "inserted overlapping target must be caught");
  assert.equal(dirtySweep.firstOverlap?.rangeId, "t_overlap");

  // 3. verifyProject also enforces MAX_CATALOG_PLACEMENTS before resolving/checking overlaps
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cap-proj-"));
  try {
    const pDir = join(dir, "proj");
    assert.equal(runCli(["create", pDir, "--range", "entry:0:64", "--leaf", "31 c0 c3"]).status, 0);
    const pf = JSON.parse(readFileSync(join(pDir, "project.json"), "utf8")) as { ranges: unknown[] };
    pf.ranges = overCapRanges;
    writeFileSync(join(pDir, "project.json"), JSON.stringify(pf), "utf8");
    writeFileSync(join(pDir, "app.bin"), Buffer.alloc(overCapCount * 16, 0x90));
    const tv0 = Date.now();
    const vRes = verifyProject({ projectDir: pDir, verifierVersion: "0.0.0" });
    const tvMs = Date.now() - tv0;
    assert.equal(vRes.ok, false, "verifyProject must fail closed on over-cap catalog placements");
    assert.equal(vRes.code, "capacity-overflow");
    assert.ok(tvMs < 2000, `verifyProject over-cap refusal must be fast, took ${String(tvMs)}ms`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("return-safety check accepts direct calls to verified pure ranges by PT_LOAD vaddr and refuses unsafe, interior, memory-writing, recursive, unpinned, and AArch64 bl calls", () => {
  const roBundle = readBundle(join(ROOT, "catalog", "core", "find_byte@0.0.0", "x86_64"));
  const rwBundle = readBundle(join(ROOT, "catalog", "core", "memset@0.0.0", "x86_64"));
  assert.equal(roBundle.ok, true);
  assert.equal(rwBundle.ok, true);
  if (!roBundle.ok || !rwBundle.ok) return;

  const callerOff = 0x1000;
  const calleeOff = 0x2000;
  const callerVa = 0x401000;
  const calleeVa = 0x403000; // distinct PT_LOAD load bias from caller (0x401000 vs 0x400000)

  const buildTwoSegElf = (machine: number, callerBytes: number[], calleeBytes: number[]): number[] => {
    const phnum = 4; // RO hdrs + RX caller + RX callee + PT_GNU_STACK
    const hdrBytes = 64 + 56 * phnum;
    const buf = Buffer.alloc(calleeOff + calleeBytes.length, 0);
    const hdr = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(machine), ...u32le(1),
      ...u64le(callerVa), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(phnum), ...u16le(0), ...u16le(0), ...u16le(0),
      // PT_LOAD 0: PF_R headers
      ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(0x400000), ...u64le(0x400000),
      ...u64le(hdrBytes), ...u64le(hdrBytes), ...u64le(0x1000),
      // PT_LOAD 1: PF_R|X caller (bias 0x400000)
      ...u32le(1), ...u32le(5), ...u64le(callerOff), ...u64le(callerVa), ...u64le(callerVa),
      ...u64le(callerBytes.length), ...u64le(callerBytes.length), ...u64le(0x1000),
      // PT_LOAD 2: PF_R|X callee (bias 0x401000)
      ...u32le(1), ...u32le(5), ...u64le(calleeOff), ...u64le(calleeVa), ...u64le(calleeVa),
      ...u64le(calleeBytes.length), ...u64le(calleeBytes.length), ...u64le(0x1000),
      // PT_GNU_STACK (NX)
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
    ];
    Buffer.from(hdr).copy(buf, 0);
    Buffer.from(callerBytes).copy(buf, callerOff);
    Buffer.from(calleeBytes).copy(buf, calleeOff);
    return Array.from(buf);
  };

  // x86-64 `call rel32; ret` from callerVa (0x401000, nextIp = +5):
  const callTo = (targetVa: number): number[] => {
    const rel = (targetVa - (callerVa + 5)) | 0;
    return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff, 0xc3];
  };

  // 1. Positive: direct call to a verified pure authored helper span at its PT_LOAD vaddr, then ret.
  const pureAuthoredHelper = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
  const okAuthored = verifyElf(buildTwoSegElf(62, callTo(calleeVa), pureAuthoredHelper), {
    layout: "standalone",
    ranges: [
      { range_id: "caller", file_offset: callerOff, capacity: 6, used_length: 6, allowed_edges: [] },
      { range_id: "helper", file_offset: calleeOff, capacity: 3, used_length: 3, allowed_edges: [] },
    ],
    catalog: [],
  });
  assert.equal(okAuthored.ok, true, okAuthored.message);

  // 2. Negative: direct call into an interior offset (+2) of a pinned catalog bundle, then ret -> refused.
  const badInterior = verifyElf(buildTwoSegElf(62, callTo(calleeVa + 2), roBundle.bytes), {
    layout: "standalone",
    ranges: [{ range_id: "caller", file_offset: callerOff, capacity: 6, used_length: 6, allowed_edges: [] }],
    catalog: [
      {
        range_id: "ro_callee",
        file_offset: calleeOff,
        capacity: roBundle.bytes.length,
        used_length: roBundle.bytes.length,
        verification_mode: "self_verified",
        side_effect_class: "pure",
      },
    ],
    pinnedCatalog: ["ro_callee"],
  });
  assert.equal(badInterior.ok, false);
  assert.equal(badInterior.code, "elf-syscall");
  assert.match(badInterior.message, /uncontrolled return/);

  // 3. Negative: direct call to an unpinned catalog span, then ret -> refused.
  const badUnpinned = verifyElf(buildTwoSegElf(62, callTo(calleeVa), roBundle.bytes), {
    layout: "standalone",
    ranges: [{ range_id: "caller", file_offset: callerOff, capacity: 6, used_length: 6, allowed_edges: [] }],
    catalog: [
      {
        range_id: "unpinned_callee",
        file_offset: calleeOff,
        capacity: roBundle.bytes.length,
        used_length: roBundle.bytes.length,
        verification_mode: "self_verified",
        side_effect_class: "pure",
      },
    ],
  });
  assert.equal(badUnpinned.ok, false);
  assert.equal(badUnpinned.code, "elf-syscall");
  assert.match(badUnpinned.message, /uncontrolled return/);

  // 4. Negative: direct call to a memory-writing pinned catalog span (core/memset), then ret -> refused.
  const badRwCatalog = verifyElf(buildTwoSegElf(62, callTo(calleeVa), rwBundle.bytes), {
    layout: "standalone",
    ranges: [{ range_id: "caller", file_offset: callerOff, capacity: 6, used_length: 6, allowed_edges: [] }],
    catalog: [
      {
        range_id: "rw_callee",
        file_offset: calleeOff,
        capacity: rwBundle.bytes.length,
        used_length: rwBundle.bytes.length,
        verification_mode: "self_verified",
        side_effect_class: "mem_write",
      },
    ],
    pinnedCatalog: ["rw_callee"],
  });
  assert.equal(badRwCatalog.ok, false);
  assert.equal(badRwCatalog.code, "elf-syscall");
  assert.match(badRwCatalog.message, /uncontrolled return/);

  // 5. Negative: direct call to an authored helper that writes [rsp] (`mov [rsp], rax; ret`), then ret -> refused.
  const stackWriteHelper = [0x48, 0x89, 0x04, 0x24, 0xc3];
  const badAuthoredWrite = verifyElf(buildTwoSegElf(62, callTo(calleeVa), stackWriteHelper), {
    layout: "standalone",
    ranges: [
      { range_id: "caller", file_offset: callerOff, capacity: 6, used_length: 6, allowed_edges: [] },
      { range_id: "helper", file_offset: calleeOff, capacity: 5, used_length: 5, allowed_edges: [] },
    ],
    catalog: [],
  });
  assert.equal(badAuthoredWrite.ok, false);
  assert.equal(badAuthoredWrite.code, "elf-syscall");
  assert.match(badAuthoredWrite.message, /uncontrolled return/);

  // 6. Negative: mutually recursive returning spans (caller -> helper -> caller) -> refused.
  const relBack = (callerVa - (calleeVa + 5)) | 0;
  const recursiveHelper = [0xe8, relBack & 0xff, (relBack >>> 8) & 0xff, (relBack >>> 16) & 0xff, (relBack >>> 24) & 0xff, 0xc3];
  const badCycle = verifyElf(buildTwoSegElf(62, callTo(calleeVa), recursiveHelper), {
    layout: "standalone",
    ranges: [
      { range_id: "caller", file_offset: callerOff, capacity: 6, used_length: 6, allowed_edges: [] },
      { range_id: "helper", file_offset: calleeOff, capacity: 6, used_length: 6, allowed_edges: [] },
    ],
    catalog: [],
  });
  assert.equal(badCycle.ok, false);
  assert.equal(badCycle.code, "elf-syscall");
  assert.match(badCycle.message, /uncontrolled return/);

  // 7. Negative: AArch64 `bl +0x2000; ret` clobbers x30 -> must remain refused.
  //    bl +0x2000: imm26 = 0x2000 >> 2 = 0x800 -> 0x94000800 -> LE: 00 08 00 94
  //    ret: c0 03 5f d6
  const armCaller = [0x00, 0x08, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6];
  const armPureHelper = [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]; // mov x0, #0; ret
  const badArmBl = verifyElf(buildTwoSegElf(183, armCaller, armPureHelper), {
    arch: archById("linux-aarch64")!,
    layout: "standalone",
    ranges: [
      { range_id: "caller", file_offset: callerOff, capacity: 8, used_length: 8, allowed_edges: [] },
      { range_id: "helper", file_offset: calleeOff, capacity: 8, used_length: 8, allowed_edges: [] },
    ],
    catalog: [],
  });
  assert.equal(badArmBl.ok, false);
  assert.equal(badArmBl.code, "elf-syscall");
  assert.match(badArmBl.message, /uncontrolled return/);
});
