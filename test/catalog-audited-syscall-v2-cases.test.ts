import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

function loadBundle(relDir: string) {
  const dir = join(ROOT, relDir);
  const rawC = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
  assert.equal(rawC.ok, true, rawC.ok ? "" : rawC.message);
  if (!rawC.ok) throw new Error("bad contract json");
  const valC = validateContract(rawC.value);
  assert.equal(valC.ok, true, valC.ok ? "" : JSON.stringify(valC.errors));
  if (!valC.ok) throw new Error("invalid contract");

  const hexPath = join(dir, "x86_64", "code.hex");
  const parsedHex = parseHexInput(readFileSync(hexPath, "utf8"));
  assert.equal(parsedHex.ok, true, parsedHex.ok ? "" : parsedHex.error.message);
  if (!parsedHex.ok) throw new Error("bad hex");

  const resolvedPub = resolveBundleFileOnDisk(dir, "tests/public.json");
  assert.ok(resolvedPub !== null, `missing tests/public.json for ${dir}`);
  const rawPub = parseJson(readFileSync(resolvedPub.path, "utf8"));
  assert.equal(rawPub.ok, true, rawPub.ok ? "" : rawPub.message);
  if (!rawPub.ok) throw new Error("bad public.json");

  return { contract: valC.value, bytes: parsedHex.bytes, publicCases: rawPub.value };
}

test("all linux-x86_64 audited_syscall_primitive catalog bundles have non-empty tests/public.json", () => {
  const sysDir = join(ROOT, "catalog", "sys", "x86_64");
  const emptyBundles: string[] = [];
  let checked = 0;

  for (const name of readdirSync(sysDir).sort()) {
    const bp = join(sysDir, name);
    if (!statSync(bp).isDirectory()) continue;
    const cp = join(bp, "contract.json");
    if (!existsSync(cp)) continue;
    const c = JSON.parse(readFileSync(cp, "utf8")) as { verification_mode?: string; target?: string };
    if (c.verification_mode !== "audited_syscall_primitive" || c.target !== "linux-x86_64") continue;
    checked += 1;
    const pubRes = resolveBundleFileOnDisk(bp, "tests/public.json");
    assert.ok(pubRes !== null, `missing tests/public.json for catalog/sys/x86_64/${name}`);
    const pub = JSON.parse(readFileSync(pubRes.path, "utf8")) as { cases?: unknown[] };
    if (!Array.isArray(pub.cases) || pub.cases.length === 0) {
      emptyBundles.push(`catalog/sys/x86_64/${name}`);
    }
  }

  assert.ok(checked >= 19, `expected >= 19 x86-64 audited_syscall_primitive bundles, got ${String(checked)}`);
  assert.deepEqual(
    emptyBundles,
    [],
    `audited_syscall_primitive bundles with empty tests/public.json: ${emptyBundles.join(", ")}`,
  );
});

test("sys/mmap_guarded, sys/mprotect_guarded, and sys/seccomp_install v2 public cases execute live and catch removed W^X guard", () => {
  const targets = [
    { rel: "catalog/sys/x86_64/mmap_guarded@0.0.0", minCases: 3 },
    { rel: "catalog/sys/x86_64/mprotect_guarded@0.0.0", minCases: 4 },
    { rel: "catalog/sys/x86_64/seccomp_install@0.0.0", minCases: 1 },
  ];

  for (const t of targets) {
    const b = loadBundle(t.rel);
    const report = runPublicCases(b.contract.id, b.bytes, b.publicCases, "linux-x86_64", b.contract);
    if (report.host !== "") return; // no guest-exec on this host
    assert.ok(
      report.executed >= t.minCases,
      `${t.rel}: expected >= ${String(t.minCases)} executed cases, got ${String(report.executed)} (${JSON.stringify(report.cases)})`,
    );
    assert.equal(report.failed, 0, `${t.rel} failed: ${JSON.stringify(report.cases)}`);
    assert.equal(report.skipped, 0, `${t.rel} skipped: ${JSON.stringify(report.cases)}`);
  }

  // Negative control: NOP out the PROT_EXEC W^X check (`jne 0x15` at offset 8..9 -> `90 90`)
  // in sys/mmap_guarded -> its v2 test suite MUST catch the removed W^X guard!
  const mg = loadBundle("catalog/sys/x86_64/mmap_guarded@0.0.0");
  const brokenBytes = [...mg.bytes];
  assert.equal(brokenBytes[8], 0x75, "expected jne opcode at offset 8 of mmap_guarded");
  brokenBytes[8] = 0x90;
  brokenBytes[9] = 0x90;
  const badReport = runPublicCases(mg.contract.id, brokenBytes, mg.publicCases, "linux-x86_64", mg.contract);
  if (badReport.host !== "") return;
  assert.ok(
    badReport.failed >= 1,
    `mutated mmap_guarded without W^X guard must fail at least 1 public case (got ${JSON.stringify(badReport.cases)})`,
  );
});
