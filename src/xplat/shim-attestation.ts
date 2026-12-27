/**
 * Cross-platform host shim digest attestation & 1-byte tamper detector (`DEF-29` / `FB2-01`).
 *
 * Computes canonical SHA-256 digests and byte sizes for the audited native host templates across
 * all three operating systems (`linux`, `macos`, `win32`) and verifies a live directory against
 * a pinned manifest fail-closed (any 1-byte mutation, missing file, or invalid digest fails).
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type HostShimOs = "linux" | "macos" | "win32";

export const HOST_SHIM_FILES: Readonly<Record<HostShimOs, string>> = {
  linux: "native/app-template-linux.c",
  macos: "native/app-template-macos.m",
  win32: "native/app-template-win32.c",
};

export const ALL_HOST_SHIM_OSES: readonly HostShimOs[] = ["linux", "macos", "win32"];

export type HostShimEntry = {
  readonly os: HostShimOs;
  readonly rel_path: string;
  readonly bytes: number;
  readonly sha256: string;
};

export type HostShimManifest = {
  readonly schema: "zerolang-xplat-shim-manifest-v1";
  readonly root_sha256: string;
  readonly shims: readonly HostShimEntry[];
};

export type HostShimVerifyResult =
  | { readonly ok: true; readonly root_sha256: string }
  | {
      readonly ok: false;
      readonly code: "shim-missing" | "shim-digest-mismatch" | "shim-manifest-invalid";
      readonly os: HostShimOs | null;
      readonly message: string;
    };

const HEX64_RE = /^[0-9a-f]{64}$/;

function sha256Buf(data: Buffer | Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function computeRootDigest(entries: readonly HostShimEntry[]): string {
  const canonical = entries
    .slice()
    .sort((a, b) => a.os.localeCompare(b.os))
    .map((e) => `${e.os}:${e.rel_path}:${String(e.bytes)}:${e.sha256}`)
    .join("\n");
  return sha256Buf(canonical + "\n");
}

export function buildHostShimManifest(repoRoot: string): HostShimManifest {
  const shims: HostShimEntry[] = [];
  for (let i = 0; i < ALL_HOST_SHIM_OSES.length; i++) {
    const os = ALL_HOST_SHIM_OSES[i]!;
    const rel = HOST_SHIM_FILES[os];
    const full = join(repoRoot, rel);
    if (!existsSync(full)) {
      throw new Error(`missing required host shim '${rel}'`);
    }
    const buf = readFileSync(full);
    shims.push({
      os,
      rel_path: rel,
      bytes: buf.length,
      sha256: sha256Buf(buf),
    });
  }
  return {
    schema: "zerolang-xplat-shim-manifest-v1",
    root_sha256: computeRootDigest(shims),
    shims,
  };
}

export function verifyHostShimManifest(repoRoot: string, expected: HostShimManifest): HostShimVerifyResult {
  if (
    expected.schema !== "zerolang-xplat-shim-manifest-v1" ||
    !HEX64_RE.test(expected.root_sha256) ||
    expected.shims.length !== ALL_HOST_SHIM_OSES.length
  ) {
    return {
      ok: false,
      code: "shim-manifest-invalid",
      os: null,
      message: "expected shim manifest schema, root_sha256, or OS coverage is invalid",
    };
  }

  const byOs = new Map<HostShimOs, HostShimEntry>();
  for (let i = 0; i < expected.shims.length; i++) {
    const entry = expected.shims[i]!;
    if (byOs.has(entry.os) || !HEX64_RE.test(entry.sha256) || !Number.isSafeInteger(entry.bytes) || entry.bytes <= 0) {
      return {
        ok: false,
        code: "shim-manifest-invalid",
        os: entry.os,
        message: `invalid or duplicate shim entry for '${entry.os}'`,
      };
    }
    if (entry.rel_path !== HOST_SHIM_FILES[entry.os]) {
      return {
        ok: false,
        code: "shim-manifest-invalid",
        os: entry.os,
        message: `unexpected rel_path '${entry.rel_path}' for '${entry.os}'`,
      };
    }
    byOs.set(entry.os, entry);
  }

  if (computeRootDigest(expected.shims) !== expected.root_sha256) {
    return {
      ok: false,
      code: "shim-manifest-invalid",
      os: null,
      message: "expected shim manifest root_sha256 does not match its entries",
    };
  }

  for (let i = 0; i < ALL_HOST_SHIM_OSES.length; i++) {
    const os = ALL_HOST_SHIM_OSES[i]!;
    const exp = byOs.get(os);
    if (exp === undefined) {
      return { ok: false, code: "shim-manifest-invalid", os, message: `manifest missing OS '${os}'` };
    }
    const full = join(repoRoot, exp.rel_path);
    if (!existsSync(full)) {
      return { ok: false, code: "shim-missing", os, message: `host shim '${exp.rel_path}' is missing` };
    }
    const actual = readFileSync(full);
    const actualSha = sha256Buf(actual);
    if (actual.length !== exp.bytes || actualSha !== exp.sha256) {
      return {
        ok: false,
        code: "shim-digest-mismatch",
        os,
        message: `host shim '${exp.rel_path}' digest/length mismatch (expected ${exp.sha256}, got ${actualSha})`,
      };
    }
  }

  return { ok: true, root_sha256: expected.root_sha256 };
}
