import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "./harness.ts";

test("verify --project explicitly distinguishes static CET note marker from runtime kernel/CPU enforcement", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-cet-marker-"));
  try {
    // 1. CET-marked project (elf64-pie-cet)
    const cetDir = join(tmp, "cet");
    const initCet = runCli(["new", cetDir, "--template", "elf64-pie-cet"]);
    assert.equal(initCet.status, 0, initCet.stdout + initCet.stderr);
    const vCet = runCli(["verify", "--project", cetDir, "--cet", "required", "--full"]);
    assert.equal(vCet.status, 0, vCet.stdout + vCet.stderr);
    const jCet = JSON.parse(vCet.stdout) as { ok: boolean; elf: { elf: { hardening: Record<string, unknown> } } };
    assert.equal(jCet.ok, true);
    assert.equal(jCet.elf.elf.hardening["cet_ibt"], true);
    assert.equal(jCet.elf.elf.hardening["cet_shstk"], true);
    assert.equal(jCet.elf.elf.hardening["cet_marker_present"], true, "CET-marked ELF must set cet_marker_present=true");
    assert.equal(
      jCet.elf.elf.hardening["cet_runtime_enforced"],
      "unverified",
      "static ELF verifier must explicitly report cet_runtime_enforced='unverified'",
    );

    // 2. Non-CET project (elf64-pie)
    const plainDir = join(tmp, "plain");
    const initPlain = runCli(["new", plainDir, "--template", "elf64-pie"]);
    assert.equal(initPlain.status, 0, initPlain.stdout + initPlain.stderr);
    const vPlain = runCli(["verify", "--project", plainDir, "--full"]);
    assert.equal(vPlain.status, 0, vPlain.stdout + vPlain.stderr);
    const jPlain = JSON.parse(vPlain.stdout) as { ok: boolean; elf: { elf: { hardening: Record<string, unknown> } } };
    assert.equal(jPlain.ok, true);
    assert.equal(jPlain.elf.elf.hardening["cet_marker_present"], false, "non-CET ELF must set cet_marker_present=false");
    assert.equal(jPlain.elf.elf.hardening["cet_runtime_enforced"], "unverified");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
