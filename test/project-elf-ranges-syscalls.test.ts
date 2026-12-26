import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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

    // 4. Write a real standalone ELF64 image (RO ELF header in `elf_hdr` data range + RX code at 0x1000) and verify!
    //    Previously, the `\x7fELF` bytes in `elf_hdr` caused a redundant-REX decode refusal.
    const code = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]; // mov eax, 231; xor edi, edi; syscall
    const codeOff = 0x1000;
    const vaddrBase = 0x400000;
    const headerBytes = 64 + 56 * 3;
    const elfBytes = [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(62), ...u32le(1),
      ...u64le(vaddrBase + codeOff), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(3), ...u16le(0), ...u16le(0), ...u16le(0),
      // PT_LOAD 0: PF_R header (at 0x0, size 232)
      ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(vaddrBase), ...u64le(vaddrBase),
      ...u64le(headerBytes), ...u64le(headerBytes), ...u64le(0x1000),
      // PT_LOAD 1: PF_R|PF_X code (at 0x1000, size 9)
      ...u32le(1), ...u32le(5), ...u64le(codeOff), ...u64le(vaddrBase + codeOff), ...u64le(vaddrBase + codeOff),
      ...u64le(code.length), ...u64le(code.length), ...u64le(0x1000),
      // PT_GNU_STACK (NX)
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ...new Array<number>(codeOff - headerBytes).fill(0),
      ...code,
    ];
    // Trim project ranges to the exact standalone ELF layout (elf_hdr data + entry code)
    const cleanProj = join(dir, "elf-proj");
    const c2 = runCli([
      "create", cleanProj,
      "--abi", "zerolang-module-v1",
      "--range", `elf_hdr:0:${String(headerBytes)}:data`,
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
        "--range", `elf_hdr:0:${String(headerBytes)}:data`,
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
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
