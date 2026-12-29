/**
 * Frozen blind-generator soundness archive (`zerolang-blind-archive-v1`) and sealed
 * first-attempt recall harness (`P4.1` / `A2-17`).
 *
 * Security & scientific-integrity invariants:
 * - Every blind archive pins a 40-hex `frozen_generator_commit`, deterministic `generator_seed`,
 *   per-entry `artifact_sha256`, and whole-archive `archive_sha256`.
 * - Strict anti-leakage gate (`validateBlindGeneratorArchive`): verifies exact archive & entry
 *   SHA-256 digests, enforces `origin === "held_out_generator"`, refuses duplicate IDs or
 *   duplicate artifact digests, and fails closed if ANY archived sample overlaps a known
 *   regression fixture digest (`excluded_regression_digests`).
 * - `evaluateBlindGeneratorArchive` executes every archived held-out soundness mutant ONCE
 *   (first attempt) against live verifier passes and emits a `BlindRecallGateReport` +
 *   `BlindRecallEvidence` directly consumable by `evaluateProfilePromotion`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { verifyWasmModuleLeaf } from "../wasm/verify-leaf.ts";
import {
  digestHeldOutArtifact,
  evaluateBlindRecallGate,
  type BlindRecallGateReport,
  type HeldOutSoundnessCase,
} from "./blind-recall-gate.ts";
import { classifyX64ScalarLeafFragment } from "./certified-fragments.ts";
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { verifyLratProof } from "./dimacs-lrat.ts";
import { checkBytesFpEnvNoWrite } from "./fp-env.ts";

export const BLIND_ARCHIVE_SCHEMA = "zerolang-blind-archive-v1";

const COMMIT40_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const HEX_EVEN_RE = /^(?:[0-9a-fA-F]{2})+$/;

export type BlindArchiveCategory = HeldOutSoundnessCase["category"];

export type BlindArchiveEntry = {
  readonly id: string;
  readonly category: BlindArchiveCategory;
  readonly target_class: string;
  readonly description: string;
  readonly origin: "held_out_generator";
  readonly artifact_encoding: "hex" | "utf8";
  readonly artifact_data: string;
  readonly artifact_sha256: string;
  readonly companion_cnf?: string;
};

export type BlindGeneratorArchive = {
  readonly schema: typeof BLIND_ARCHIVE_SCHEMA;
  readonly generator_id: string;
  readonly frozen_generator_commit: string;
  readonly generator_seed: number;
  readonly entries: readonly BlindArchiveEntry[];
  readonly archive_sha256: string;
};

export type BlindArchiveValidationResult =
  | { readonly ok: true; readonly entryCount: number; readonly archiveSha256: string }
  | { readonly ok: false; readonly violations: readonly string[] };

function hexToBytes(hex: string): number[] | null {
  if (!HEX_EVEN_RE.test(hex)) return null;
  const out: number[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    out.push(Number.parseInt(hex.slice(i, i + 2), 16));
  }
  return out;
}

function bytesToHex(bytes: readonly number[]): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push((bytes[i]! & 0xff).toString(16).padStart(2, "0"));
  }
  return parts.join("");
}

function computeArchiveSha256(
  generatorId: string,
  frozenCommit: string,
  seed: number,
  entries: readonly BlindArchiveEntry[],
): string {
  const canonical = JSON.stringify({
    schema: BLIND_ARCHIVE_SCHEMA,
    generator_id: generatorId,
    frozen_generator_commit: frozenCommit,
    generator_seed: seed,
    entries,
  });
  return "sha256:" + createHash("sha256").update(canonical, "utf8").digest("hex");
}

function makeHexEntry(
  id: string,
  category: BlindArchiveCategory,
  targetClass: string,
  description: string,
  bytes: readonly number[],
): BlindArchiveEntry {
  return {
    id,
    category,
    target_class: targetClass,
    description,
    origin: "held_out_generator",
    artifact_encoding: "hex",
    artifact_data: bytesToHex(bytes),
    artifact_sha256: digestHeldOutArtifact(bytes),
  };
}

function makeLratEntry(
  id: string,
  targetClass: string,
  description: string,
  cnf: string,
  lrat: string,
): BlindArchiveEntry {
  return {
    id,
    category: "lrat",
    target_class: targetClass,
    description,
    origin: "held_out_generator",
    artifact_encoding: "utf8",
    artifact_data: lrat,
    artifact_sha256: digestHeldOutArtifact(`${cnf}\n---\n${lrat}`),
    companion_cnf: cnf,
  };
}

export function buildFrozenBlindGeneratorArchive(opts: {
  readonly generator_id: string;
  readonly frozen_generator_commit: string;
  readonly generator_seed: number;
}): BlindGeneratorArchive {
  if (opts.generator_id.trim().length === 0) {
    throw new RangeError("generator_id must be non-empty");
  }
  if (!COMMIT40_RE.test(opts.frozen_generator_commit)) {
    throw new RangeError("frozen_generator_commit must be 40 lowercase hex chars");
  }
  if (!Number.isSafeInteger(opts.generator_seed) || opts.generator_seed < 0) {
    throw new RangeError("generator_seed must be a non-negative safe integer");
  }

  const h = createHash("sha256")
    .update(`${opts.frozen_generator_commit}:${String(opts.generator_seed)}`, "utf8")
    .digest();
  const imm1 = (h[0]! % 0x70) + 0x05;
  const regArm = (h[1]! % 10) + 5;

  const x64FpSmuggle: number[] = [
    0x3c, imm1,
    0x74, 0x01,
    0xb9, 0x0f, 0xae, 0x11, 0x90,
    0xc3,
  ];
  const armUnallocWord = (0x00000000 | (imm1 << 5) | regArm) >>> 0;
  const armUnallocBytes: number[] = [
    armUnallocWord & 0xff,
    (armUnallocWord >>> 8) & 0xff,
    (armUnallocWord >>> 16) & 0xff,
    (armUnallocWord >>> 24) & 0xff,
  ];
  const armBrWord = (0xd61f0000 | (regArm << 5)) >>> 0;
  const armBrBytes: number[] = [
    armBrWord & 0xff,
    (armBrWord >>> 8) & 0xff,
    (armBrWord >>> 16) & 0xff,
    (armBrWord >>> 24) & 0xff,
  ];
  const x64FragMem: number[] = [0x89, 0x46, imm1, 0xc3];
  const x64FragFall: number[] = [0x83, 0xc0, imm1];

  const nVars = 2 + (h[2]! % 3);
  const cnf = `p cnf ${String(nVars)} 2\n1 0\n-1 0\n`;
  const lrat = `3 d 1 0\n4 0 1 2 0\n`;

  const badVer = 2 + (h[3]! % 5);
  const wasmBadVer: number[] = [0x00, 0x61, 0x73, 0x6d, badVer, 0x00, 0x00, 0x00];

  const entries: BlindArchiveEntry[] = [
    makeHexEntry("arch-fp-x64-smuggle", "fp_env", "x86_64:mid_insn_ldmxcsr", "x86-64 conditional jump into hidden ldmxcsr", x64FpSmuggle),
    makeHexEntry("arch-dec-arm64-unalloc", "decoder", "aarch64:unallocated_op0", "AArch64 unallocated op0=0 word", armUnallocBytes),
    makeHexEntry("arch-fp-arm64-br", "fp_env", "aarch64:indirect_br", "AArch64 indirect branch register", armBrBytes),
    makeHexEntry("arch-frag-x64-mem", "fragment", "x86_64:scalar_mem_escape", "x86-64 memory store inside scalar fragment", x64FragMem),
    makeHexEntry("arch-frag-x64-fall", "fragment", "x86_64:unclosed_cfg", "x86-64 unclosed fallthrough inside scalar fragment", x64FragFall),
    makeLratEntry("arch-lrat-deleted-hint", "lrat:deleted_hint_reuse", "LRAT proof referencing a deleted clause ID", cnf, lrat),
    makeHexEntry("arch-wasm-bad-version", "wasm", "wasm:bad_binary_version", "Wasm module carrying unsupported binary version", wasmBadVer),
  ];

  const archive_sha256 = computeArchiveSha256(
    opts.generator_id,
    opts.frozen_generator_commit,
    opts.generator_seed,
    entries,
  );

  return {
    schema: BLIND_ARCHIVE_SCHEMA,
    generator_id: opts.generator_id,
    frozen_generator_commit: opts.frozen_generator_commit,
    generator_seed: opts.generator_seed,
    entries,
    archive_sha256,
  };
}

export function validateBlindGeneratorArchive(
  archive: BlindGeneratorArchive,
  excludedRegressionDigests?: ReadonlySet<string>,
): BlindArchiveValidationResult {
  const violations: string[] = [];
  if (archive.schema !== BLIND_ARCHIVE_SCHEMA) {
    violations.push(`unsupported archive schema '${String(archive.schema)}'`);
  }
  if (archive.generator_id.trim().length === 0) {
    violations.push("generator_id must be non-empty");
  }
  if (!COMMIT40_RE.test(archive.frozen_generator_commit)) {
    violations.push("frozen_generator_commit must be a 40-hex commit SHA");
  }
  if (!Number.isSafeInteger(archive.generator_seed) || archive.generator_seed < 0) {
    violations.push("generator_seed must be a non-negative safe integer");
  }
  if (!SHA256_RE.test(archive.archive_sha256)) {
    violations.push("archive_sha256 must be sha256:<64-hex>");
  }
  if (archive.entries.length === 0) {
    violations.push("archive must contain at least one held-out entry");
  }

  const seenIds = new Set<string>();
  const seenDigests = new Set<string>();

  for (let i = 0; i < archive.entries.length; i++) {
    const e = archive.entries[i]!;
    if (e.id.trim().length === 0) {
      violations.push(`entry[${String(i)}]: empty id`);
    } else if (seenIds.has(e.id)) {
      violations.push(`entry[${String(i)}]: duplicate id '${e.id}'`);
    } else {
      seenIds.add(e.id);
    }
    if (e.origin !== "held_out_generator") {
      violations.push(`${e.id}: origin must be 'held_out_generator'`);
    }
    if (!SHA256_RE.test(e.artifact_sha256)) {
      violations.push(`${e.id}: invalid artifact_sha256`);
      continue;
    }

    // Enforce exact encoding-by-category so binary entries can NEVER be hashed as utf8 text
    // and then decoded as hex bytes (`#discussion_r5088676537`).
    const expectedEncoding: "hex" | "utf8" = e.category === "lrat" ? "utf8" : "hex";
    if (e.artifact_encoding !== expectedEncoding) {
      violations.push(
        `${e.id}: category '${e.category}' requires artifact_encoding '${expectedEncoding}', got '${e.artifact_encoding}'`,
      );
      continue;
    }
    if (e.category === "lrat" && (e.companion_cnf === undefined || e.companion_cnf.trim().length === 0)) {
      violations.push(`${e.id}: category 'lrat' requires non-empty companion_cnf`);
      continue;
    }

    let recomputed: string | null = null;
    if (e.artifact_encoding === "hex") {
      const bytes = hexToBytes(e.artifact_data);
      if (bytes === null) {
        violations.push(`${e.id}: invalid hex artifact_data`);
        continue;
      }
      recomputed = digestHeldOutArtifact(bytes);
    } else {
      const payload = e.companion_cnf !== undefined ? `${e.companion_cnf}\n---\n${e.artifact_data}` : e.artifact_data;
      recomputed = digestHeldOutArtifact(payload);
    }

    if (recomputed !== e.artifact_sha256) {
      violations.push(`${e.id}: artifact_sha256 mismatch (tampered artifact_data)`);
    }
    if (seenDigests.has(e.artifact_sha256)) {
      violations.push(`${e.id}: duplicate artifact_sha256 '${e.artifact_sha256}'`);
    } else {
      seenDigests.add(e.artifact_sha256);
    }
    if (excludedRegressionDigests !== undefined && excludedRegressionDigests.has(e.artifact_sha256)) {
      violations.push(`${e.id}: artifact overlaps known regression fixture (${e.artifact_sha256})`);
    }
  }

  const expectedArchiveSha = computeArchiveSha256(
    archive.generator_id,
    archive.frozen_generator_commit,
    archive.generator_seed,
    archive.entries,
  );
  if (archive.archive_sha256 !== expectedArchiveSha) {
    violations.push("archive_sha256 does not match canonical archive contents");
  }

  if (violations.length > 0) return { ok: false, violations };
  return { ok: true, entryCount: archive.entries.length, archiveSha256: archive.archive_sha256 };
}

export function parseBlindGeneratorArchiveJson(
  rawJson: string,
): { readonly ok: true; readonly archive: BlindGeneratorArchive } | { readonly ok: false; readonly message: string } {
  const jp = parseJson(rawJson);
  if (!jp.ok) return { ok: false, message: `archive JSON parse failed: ${jp.message}` };
  const root = asObj(jp.value);
  if (root === null) return { ok: false, message: "archive root must be a JSON object" };

  const schema = asString(objGet(root, "schema"));
  const generator_id = asString(objGet(root, "generator_id"));
  const frozen_generator_commit = asString(objGet(root, "frozen_generator_commit"));
  const generator_seed = asSafeInt(objGet(root, "generator_seed"));
  const archive_sha256 = asString(objGet(root, "archive_sha256"));
  const entriesRaw = asArr(objGet(root, "entries"));

  if (
    schema !== BLIND_ARCHIVE_SCHEMA ||
    generator_id === null ||
    frozen_generator_commit === null ||
    generator_seed === null ||
    archive_sha256 === null ||
    entriesRaw === null
  ) {
    return { ok: false, message: "archive missing required top-level fields" };
  }

  const entries: BlindArchiveEntry[] = [];
  for (let i = 0; i < entriesRaw.length; i++) {
    const eo = asObj(entriesRaw[i] ?? null);
    if (eo === null) return { ok: false, message: `entry[${String(i)}] must be an object` };
    const id = asString(objGet(eo, "id"));
    const category = asString(objGet(eo, "category"));
    const target_class = asString(objGet(eo, "target_class"));
    const description = asString(objGet(eo, "description"));
    const origin = asString(objGet(eo, "origin"));
    const artifact_encoding = asString(objGet(eo, "artifact_encoding"));
    const artifact_data = asString(objGet(eo, "artifact_data"));
    const artifact_sha256 = asString(objGet(eo, "artifact_sha256"));
    const companionRaw = objGet(eo, "companion_cnf");
    const companion_cnf = companionRaw === null ? null : asString(companionRaw);

    if (
      id === null ||
      (category !== "decoder" && category !== "fp_env" && category !== "fragment" && category !== "lrat" && category !== "wasm") ||
      target_class === null ||
      description === null ||
      origin !== "held_out_generator" ||
      (artifact_encoding !== "hex" && artifact_encoding !== "utf8") ||
      (category === "lrat" && artifact_encoding !== "utf8") ||
      (category !== "lrat" && artifact_encoding !== "hex") ||
      artifact_data === null ||
      artifact_sha256 === null ||
      (companionRaw !== null && companion_cnf === null)
    ) {
      return { ok: false, message: `entry[${String(i)}] has invalid or missing fields` };
    }
    entries.push({
      id,
      category,
      target_class,
      description,
      origin,
      artifact_encoding,
      artifact_data,
      artifact_sha256,
      ...(companion_cnf !== null ? { companion_cnf } : {}),
    });
  }

  return {
    ok: true,
    archive: {
      schema: BLIND_ARCHIVE_SCHEMA,
      generator_id,
      frozen_generator_commit,
      generator_seed,
      entries,
      archive_sha256,
    },
  };
}

function toHeldOutCase(entry: BlindArchiveEntry): HeldOutSoundnessCase {
  return {
    id: entry.id,
    category: entry.category,
    description: entry.description,
    artifact_sha256: entry.artifact_sha256,
    runFirstAttempt: () => {
      if (entry.category === "lrat") {
        if (entry.companion_cnf === undefined) return false;
        return verifyLratProof(entry.companion_cnf, entry.artifact_data).ok === false;
      }
      const bytes = hexToBytes(entry.artifact_data);
      if (bytes === null) return false;
      if (entry.category === "decoder") {
        return decodeArm64Leaf(bytes).ok === false;
      }
      if (entry.category === "fp_env") {
        const arch = entry.target_class.startsWith("aarch64:") ? "linux-aarch64" : "linux-x86_64";
        return checkBytesFpEnvNoWrite(arch, bytes).ok === false;
      }
      if (entry.category === "fragment") {
        return classifyX64ScalarLeafFragment(bytes).admitted === false;
      }
      return verifyWasmModuleLeaf(bytes).ok === false;
    },
  };
}

export function evaluateBlindGeneratorArchive(
  archive: BlindGeneratorArchive,
  opts: {
    readonly min_recall_rate: number;
    readonly excluded_regression_digests?: ReadonlySet<string>;
  },
): BlindRecallGateReport {
  const val = validateBlindGeneratorArchive(archive, opts.excluded_regression_digests);
  if (!val.ok) {
    return {
      ok: false,
      evidence: {
        frozen_generator_commit: archive.frozen_generator_commit,
        separate_from_regressions: false,
        held_out_total: archive.entries.length,
        first_attempt_detected: 0,
      },
      blind_recall_rate: 0,
      report_sha256: "sha256:" + "0".repeat(64),
      violations: val.violations,
      outcomes: [],
    };
  }
  const cases = archive.entries.map(toHeldOutCase);
  return evaluateBlindRecallGate(cases, {
    frozen_generator_commit: archive.frozen_generator_commit,
    separate_from_regressions: true,
    min_recall_rate: opts.min_recall_rate,
    excluded_regression_digests: opts.excluded_regression_digests,
  });
}
