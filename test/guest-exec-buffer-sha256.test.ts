import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { guestDebugArguments } from "../src/host/guest-debug.ts";
import { DEFAULT_LIMITS, elfArguments, guestArguments } from "../src/host/guest-exec.ts";
import { ROOT } from "./harness.ts";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

test("guestArguments, elfArguments, and guestDebugArguments automatically emit --expected-code-sha256", () => {
  const code = Uint8Array.from([0x31, 0xc0, 0xc3]);
  const codeSha = sha256Hex(code);
  const leafArgs = guestArguments(
    {
      code,
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 64,
      unverified: false,
      requireNamespaces: false,
    },
    "/tmp/code.bin",
    "/tmp/stdin.bin",
  );
  const leafIdx = leafArgs.indexOf("--expected-code-sha256");
  assert.ok(leafIdx >= 0);
  assert.equal(leafArgs[leafIdx + 1], codeSha);

  const elfBytes = Uint8Array.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
  const elfSha = sha256Hex(elfBytes);
  const elfArgs = elfArguments(
    {
      elf: elfBytes,
      stdin: new Uint8Array(0),
      argv: [],
      limits: DEFAULT_LIMITS,
      maxCode: 65536,
      maxInput: 4096,
      stackBytes: 65536,
      allowSyscalls: "elf-static",
      fixtureDir: null,
      requireNamespaces: false,
    },
    "/tmp/image.elf",
    "/tmp/stdin.bin",
  );
  const elfIdx = elfArgs.indexOf("--expected-code-sha256");
  assert.ok(elfIdx >= 0);
  assert.equal(elfArgs[elfIdx + 1], elfSha);

  const dbgArgs = guestDebugArguments(
    { elf: elfBytes },
    "/tmp/guest.elf",
    "/tmp/stdin.bin",
    "elf-static",
  );
  const dbgIdx = dbgArgs.indexOf("--expected-code-sha256");
  assert.ok(dbgIdx >= 0);
  assert.equal(dbgArgs[dbgIdx + 1], elfSha);
});

test("Linux native helpers (guest-exec, guest-debug, guest-prof) enforce --expected-code-sha256 before executing", (t) => {
  if (process.platform !== "linux") {
    t.skip("Linux native helpers only run on Linux");
    return;
  }
  const guestExec = join(ROOT, "dist", "guest-exec");
  const guestDebug = join(ROOT, "dist", "guest-debug");
  const guestProf = join(ROOT, "dist", "guest-prof");
  if (!existsSync(guestExec) || !existsSync(guestDebug) || !existsSync(guestProf)) {
    t.skip("dist/guest-* helpers not built");
    return;
  }

  const work = mkdtempSync(join(tmpdir(), "zerolang-buf-sha-"));
  try {
    // Minimal leaf code: `xor eax, eax; ret` (`31 c0 c3`)
    const code = Uint8Array.from([0x31, 0xc0, 0xc3]);
    const codeSha = sha256Hex(code);
    const wrongSha = (codeSha[0] === "0" ? "1" : "0") + codeSha.slice(1);
    const codePath = join(work, "code.bin");
    const stdinPath = join(work, "stdin.bin");
    writeFileSync(codePath, code);
    writeFileSync(stdinPath, new Uint8Array(0));

    // 1. Positive: guest-exec --code with exact matching SHA-256 succeeds.
    const okRun = spawnSync(
      guestExec,
      ["--code", codePath, "--expected-code-sha256", codeSha, "--stdin", stdinPath, "--allow-no-namespaces"],
      { encoding: "utf8" },
    );
    assert.equal(okRun.status, 0, okRun.stdout + okRun.stderr);

    // 2. Negative: 1-byte tampered / mismatched SHA-256 on guest-exec refuses with code-sha256-mismatch!
    const badExec = spawnSync(
      guestExec,
      ["--code", codePath, "--expected-code-sha256", wrongSha, "--stdin", stdinPath, "--allow-no-namespaces"],
      { encoding: "utf8" },
    );
    assert.equal(badExec.status, 1, badExec.stdout + badExec.stderr);
    assert.ok(
      (badExec.stdout + badExec.stderr).includes("code-sha256-mismatch"),
      `expected code-sha256-mismatch, got: ${badExec.stdout} ${badExec.stderr}`,
    );

    // 3. Negative: malformed and duplicate --expected-code-sha256 flags exit 2 on guest-exec.
    const malExec = spawnSync(
      guestExec,
      ["--code", codePath, "--expected-code-sha256", "not-a-sha", "--stdin", stdinPath, "--allow-no-namespaces"],
      { encoding: "utf8" },
    );
    assert.equal(malExec.status, 2);

    const dupExec = spawnSync(
      guestExec,
      [
        "--code", codePath,
        "--expected-code-sha256", codeSha,
        "--expected-code-sha256", codeSha,
        "--stdin", stdinPath,
        "--allow-no-namespaces",
      ],
      { encoding: "utf8" },
    );
    assert.equal(dupExec.status, 2);

    // 4. Negative: guest-debug and guest-prof reject mismatched --expected-code-sha256 before parsing/running ELF.
    const fakeElf = Uint8Array.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    const elfPath = join(work, "fake.elf");
    writeFileSync(elfPath, fakeElf);
    const elfWrongSha = "f".repeat(64);

    const badDbg = spawnSync(
      guestDebug,
      ["--elf", elfPath, "--expected-code-sha256", elfWrongSha, "--stdin", stdinPath, "--allow-no-namespaces"],
      { encoding: "utf8" },
    );
    assert.equal(badDbg.status, 1, badDbg.stdout + badDbg.stderr);
    assert.ok((badDbg.stdout + badDbg.stderr).includes("code-sha256-mismatch"));

    const badProf = spawnSync(
      guestProf,
      ["--elf", elfPath, "--expected-code-sha256", elfWrongSha, "--stdin", stdinPath],
      { encoding: "utf8" },
    );
    assert.equal(badProf.status, 1, badProf.stdout + badProf.stderr);
    assert.ok((badProf.stdout + badProf.stderr).includes("code-sha256-mismatch"));

    // 5. Positive control on guest-debug / guest-prof: matching SHA-256 passes buffer-parity check
    //    and reaches ELF header validation instead of failing with code-sha256-mismatch.
    const elfRightSha = sha256Hex(fakeElf);
    const okShaDbg = spawnSync(
      guestDebug,
      ["--elf", elfPath, "--expected-code-sha256", elfRightSha, "--stdin", stdinPath, "--allow-no-namespaces"],
      { encoding: "utf8" },
    );
    assert.equal((okShaDbg.stdout + okShaDbg.stderr).includes("code-sha256-mismatch"), false);

    const okShaProf = spawnSync(
      guestProf,
      ["--elf", elfPath, "--expected-code-sha256", elfRightSha, "--stdin", stdinPath],
      { encoding: "utf8" },
    );
    assert.equal((okShaProf.stdout + okShaProf.stderr).includes("code-sha256-mismatch"), false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
