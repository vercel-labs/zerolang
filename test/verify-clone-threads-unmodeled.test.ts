import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { deriveProvedSyscallSummary, proveCatalogBundleSyscalls, type SyscallSite } from "../src/verify/syscalls.ts";
import { ROOT } from "./harness.ts";

test("clone syscall summaries explicitly flag native_threads_unmodeled=true while single-threaded bundles do not", () => {
  // 1. x86-64 spawn_worker@0.0.0 (uses clone) MUST report native_threads_unmodeled: true.
  const x64HexPath = join(ROOT, "catalog/sys/x86_64/spawn_worker@0.0.0/x86_64/code.hex");
  const x64Parsed = parseHexWithMap(readFileSync(x64HexPath, "utf8"), x64HexPath);
  assert.equal(x64Parsed.ok, true);
  if (!x64Parsed.ok) return;
  const x64Proof = proveCatalogBundleSyscalls(x64Parsed.map.bytes, X86_64_ARCH);
  assert.equal(x64Proof.ok, true);
  if (!x64Proof.ok) return;
  assert.ok(x64Proof.summary.proved_syscalls.includes("clone"));
  assert.equal(
    (x64Proof.summary as Record<string, unknown>)["native_threads_unmodeled"],
    true,
    "x86-64 spawn_worker summary must explicitly set native_threads_unmodeled: true",
  );

  // 2. AArch64 spawn_worker@0.0.0 (uses clone) MUST report native_threads_unmodeled: true.
  const armHexPath = join(ROOT, "catalog/sys/arm64/spawn_worker@0.0.0/aarch64/code.hex");
  const armParsed = parseHexWithMap(readFileSync(armHexPath, "utf8"), armHexPath);
  assert.equal(armParsed.ok, true);
  if (!armParsed.ok) return;
  const armProof = proveCatalogBundleSyscalls(armParsed.map.bytes, AARCH64_ARCH);
  assert.equal(armProof.ok, true);
  if (!armProof.ok) return;
  assert.ok(armProof.summary.proved_syscalls.includes("clone"));
  assert.equal(
    (armProof.summary as Record<string, unknown>)["native_threads_unmodeled"],
    true,
    "AArch64 spawn_worker summary must explicitly set native_threads_unmodeled: true",
  );

  // 3. Direct deriveProvedSyscallSummary with a clone site MUST set native_threads_unmodeled: true.
  const cloneSite: SyscallSite = {
    span_id: "cat_spawn",
    span_kind: "catalog",
    file_offset: 0x1000,
    bytes_hex: "0f 05",
    encoding: "syscall",
    allowed: true,
    side_effect_class: "syscall:clone",
    syscall_number: 56,
    syscall_name: "clone",
  };
  const directClone = deriveProvedSyscallSummary([cloneSite]);
  assert.equal((directClone as Record<string, unknown>)["native_threads_unmodeled"], true);

  // 4. Positive control: single-threaded read@0.0.0 must NOT set native_threads_unmodeled.
  const readHexPath = join(ROOT, "catalog/sys/x86_64/read@0.0.0/x86_64/code.hex");
  const readParsed = parseHexWithMap(readFileSync(readHexPath, "utf8"), readHexPath);
  assert.equal(readParsed.ok, true);
  if (!readParsed.ok) return;
  const readProof = proveCatalogBundleSyscalls(readParsed.map.bytes, X86_64_ARCH);
  assert.equal(readProof.ok, true);
  if (!readProof.ok) return;
  assert.equal((readProof.summary as Record<string, unknown>)["native_threads_unmodeled"] ?? false, false);
});
