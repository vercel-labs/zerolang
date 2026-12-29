import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { parseCases } from "../src/catalog/cases.ts";
import { needsRootAndHasNone } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { runCli } from "./harness.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

function findAuditedSyscallBundles(): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir)) {
      const full = join(dir, ent);
      const st = statSync(full);
      if (st.isDirectory()) {
        const contractPath = join(full, "contract.json");
        try {
          const c = JSON.parse(readFileSync(contractPath, "utf8")) as {
            verification_mode?: string;
          };
          if (c.verification_mode === "audited_syscall_primitive") {
            out.push(full);
          }
        } catch {
          walk(full);
        }
      }
    }
  };
  walk(join(REPO_ROOT, "catalog"));
  out.sort();
  return out;
}

test("all 37 audited_syscall_primitive bundles across x86-64 and AArch64 have non-empty public test suites", () => {
  const bundles = findAuditedSyscallBundles();
  assert.ok(bundles.length >= 37, `expected >= 37 audited_syscall_primitive bundles, found ${String(bundles.length)}`);
  const empty: string[] = [];
  for (let i = 0; i < bundles.length; i++) {
    const dir = bundles[i]!;
    const pubRes = resolveBundleFileOnDisk(dir, "tests/public.json");
    assert.ok(pubRes !== null, `missing tests/public.json for ${dir}`);
    const pj = JSON.parse(readFileSync(pubRes.path, "utf8")) as {
      cases?: unknown[];
    };
    if (!Array.isArray(pj.cases) || pj.cases.length === 0) {
      empty.push(dir);
    }
  }
  assert.deepEqual(empty, [], `audited syscall bundles must not have empty tests/public.json: ${empty.join(", ")}`);
});

test("all 33 return-bearing audited syscall bundles use zerolang-catalog-cases-v2 and all 13 newly migrated bundles live-execute cleanly", () => {
  const bundles = findAuditedSyscallBundles();
  const nonReturnLegacyAllowed = new Set([
    "sys/x86_64/exit@0.0.0",
    "sys/x86_64/spawn_worker@0.0.0",
    "sys/arm64/exit@0.0.0",
    "sys/arm64/spawn_worker@0.0.0",
  ]);
  const unexpectedLegacy: string[] = [];
  let v2Count = 0;
  for (let i = 0; i < bundles.length; i++) {
    const dir = bundles[i]!;
    const rel = dir.slice(join(REPO_ROOT, "catalog").length + 1);
    const pubRes = resolveBundleFileOnDisk(dir, "tests/public.json");
    assert.ok(pubRes !== null, `missing tests/public.json for ${dir}`);
    const pj = JSON.parse(readFileSync(pubRes.path, "utf8")) as {
      schema?: string;
      cases?: unknown[];
    };
    if (pj.schema === "zerolang-catalog-cases-v2") {
      v2Count += 1;
    } else if (!nonReturnLegacyAllowed.has(rel)) {
      unexpectedLegacy.push(rel);
    }
  }
  assert.ok(v2Count >= 33, `expected >= 33 audited syscall bundles on zerolang-catalog-cases-v2, got ${String(v2Count)}`);
  assert.deepEqual(unexpectedLegacy, [], `return-bearing audited syscall bundles still on legacy schema: ${unexpectedLegacy.join(", ")}`);

  const newlyMigratedArm64V2 = [
    "catalog/sys/arm64/close@0.0.0",
    "catalog/sys/arm64/read@0.0.0",
    "catalog/sys/arm64/write@0.0.0",
    "catalog/sys/arm64/fstat@0.0.0",
    "catalog/sys/arm64/getcwd@0.0.0",
    "catalog/sys/arm64/getdents64@0.0.0",
    "catalog/sys/arm64/mmap@0.0.0",
    "catalog/sys/arm64/munmap@0.0.0",
    "catalog/sys/arm64/newfstatat@0.0.0",
    "catalog/sys/arm64/openat@0.0.0",
    "catalog/sys/arm64/futex_wait@0.0.0",
    "catalog/sys/arm64/seccomp_install@0.0.0",
  ];
  for (let i = 0; i < newlyMigratedArm64V2.length; i++) {
    const rel = newlyMigratedArm64V2[i]!;
    const ver = runCli(["catalog", "verify", "--dir", rel]);
    assert.equal(ver.status, 0, `${rel}: catalog verify failed: ${ver.stdout}${ver.stderr}`);
    const parsedOut = JSON.parse(ver.stdout) as {
      ok?: boolean;
      cases?: { executed?: number; failed?: number; skipped?: number };
    };
    assert.equal(parsedOut.ok, true, `${rel}: expected ok=true`);
    assert.ok((parsedOut.cases?.executed ?? 0) >= 1, `${rel}: expected >= 1 executed v2 case`);
    assert.equal(parsedOut.cases?.failed ?? 0, 0, `${rel}: expected 0 failed v2 cases`);
    assert.equal(parsedOut.cases?.skipped ?? 0, 0, `${rel}: expected 0 skipped v2 cases`);
  }

  // Native x86-64 sys/getcwd executes live on userns hosts (root=true) and skips cleanly on Landlock-only hosts.
  const x64Getcwd = runCli(["catalog", "verify", "--dir", "catalog/sys/x86_64/getcwd@0.0.0"]);
  assert.equal(x64Getcwd.status, 0, `catalog/sys/x86_64/getcwd@0.0.0 failed: ${x64Getcwd.stdout}${x64Getcwd.stderr}`);
  const x64GetcwdOut = JSON.parse(x64Getcwd.stdout) as {
    ok?: boolean;
    cases?: { executed?: number; failed?: number; skipped?: number };
  };
  assert.equal(x64GetcwdOut.ok, true);
  assert.equal(x64GetcwdOut.cases?.failed ?? 0, 0);
  assert.ok(((x64GetcwdOut.cases?.executed ?? 0) + (x64GetcwdOut.cases?.skipped ?? 0)) >= 3);

  // Regression guard: path-metadata syscall cases (e.g. getcwd) require root=true on Landlock-only hosts.
  const fakeCase = { name: "getcwd_check", syscalls: ["getcwd"] } as unknown as Parameters<typeof needsRootAndHasNone>[0];
  assert.equal(
    needsRootAndHasNone(fakeCase, { run: { isolation: { root: false, fs: true } } } as unknown as Parameters<typeof needsRootAndHasNone>[1]),
    true,
  );
  assert.equal(
    needsRootAndHasNone(fakeCase, { run: { isolation: { root: true, fs: false } } } as unknown as Parameters<typeof needsRootAndHasNone>[1]),
    false,
  );
});

test("all 7 newly populated linux-aarch64 audited syscall bundles pass catalog verify and live-execute emulated v2 guard suites", () => {
  const liveV2Targets = [
    "catalog/sys/arm64/futex_wake@0.0.0",
    "catalog/sys/arm64/mmap_guarded@0.0.0",
    "catalog/sys/arm64/mprotect_guarded@0.0.0",
    "catalog/sys/arm64/write_all@0.0.0",
  ];
  const kernelOnlyTargets = [
    "catalog/sys/arm64/futex_wait@0.0.0",
    "catalog/sys/arm64/seccomp_install@0.0.0",
    "catalog/sys/arm64/spawn_worker@0.0.0",
  ];

  for (let i = 0; i < liveV2Targets.length; i++) {
    const rel = liveV2Targets[i]!;
    const dir = join(REPO_ROOT, rel);
    const cParsed = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
    assert.equal(cParsed.ok, true);
    if (!cParsed.ok) continue;
    const cVal = validateContract(cParsed.value);
    assert.equal(cVal.ok, true, `${rel}: contract invalid`);
    const pParsed = parseJson(readFileSync(resolveBundleFileOnDisk(dir, "tests/public.json")!.path, "utf8"));
    assert.equal(pParsed.ok, true);
    if (cVal.ok && pParsed.ok) {
      const cases = parseCases(pParsed.value, cVal.value);
      assert.equal(cases.ok, true, `${rel}: parseCases failed: ${cases.ok ? "" : cases.message}`);
      if (cases.ok) assert.ok(cases.value.cases.length >= 1, `${rel}: expected >= 1 v2 case`);
    }
    const ver = runCli(["catalog", "verify", "--dir", rel]);
    assert.equal(ver.status, 0, `${rel}: catalog verify failed: ${ver.stdout}${ver.stderr}`);
    const parsedOut = JSON.parse(ver.stdout) as { ok?: boolean; cases?: { executed?: number; failed?: number } };
    assert.equal(parsedOut.ok, true);
    assert.ok((parsedOut.cases?.executed ?? 0) >= 1, `${rel}: expected >= 1 live-executed AArch64 v2 case`);
    assert.equal(parsedOut.cases?.failed ?? 0, 0);
  }

  for (let i = 0; i < kernelOnlyTargets.length; i++) {
    const rel = kernelOnlyTargets[i]!;
    const ver = runCli(["catalog", "verify", "--dir", rel]);
    assert.equal(ver.status, 0, `${rel}: catalog verify failed: ${ver.stdout}${ver.stderr}`);
  }
});
