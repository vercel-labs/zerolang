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

/**
 * Compiled-in release host shim digest manifest (`DEF-17` / `FB2-01` / `P3.2`).
 * Verified in lockstep against `native/app-template-{linux.c,macos.m,win32.c}` in
 * `test/xplat-shim-tamper.test.ts`.
 */
export const PINNED_HOST_SHIM_MANIFEST: HostShimManifest = {
  schema: "zerolang-xplat-shim-manifest-v1",
  root_sha256: "0fa612dd91edc323dd82f9b900c7f24ba6c5d8808c2f416b50901a32151021d6",
  shims: [
    {
      os: "linux",
      rel_path: "native/app-template-linux.c",
      bytes: 100146,
      sha256: "d7067a7e1d1d8c7c1ca46495149609a0111de0e7105c328e05c0b32a90dbb95a",
    },
    {
      os: "macos",
      rel_path: "native/app-template-macos.m",
      bytes: 99882,
      sha256: "e76fda19e1cd04b698fdae15015274438a43a6221c5ba647054f0b8ce2a0b3a0",
    },
    {
      os: "win32",
      rel_path: "native/app-template-win32.c",
      bytes: 94510,
      sha256: "b1b7291bde24a61373db09155275370e154da45c9cea4c633af3557a6af715d3",
    },
  ],
};

export const HOST_SHIM_GPU_HEADER_FILE = "native/zl-gpu-v1.h";

export const PINNED_HOST_SHIM_GPU_HEADER: {
  readonly rel_path: typeof HOST_SHIM_GPU_HEADER_FILE;
  readonly bytes: number;
  readonly sha256: string;
} = {
  rel_path: HOST_SHIM_GPU_HEADER_FILE,
  bytes: 51935,
  sha256: "427d8e36398f7b8824846fa6d0e6410855e4897397b8a4c699ef6264670d4bf1",
};

export function hostShimOsForAppTarget(
  target: "linux-x86_64" | "darwin-aarch64" | "win32-x86_64" | "win32-aarch64",
): HostShimOs {
  if (target === "linux-x86_64") return "linux";
  if (target === "darwin-aarch64") return "macos";
  return "win32";
}

export function verifyPinnedHostShimGpuHeader(repoRoot: string): HostShimVerifyResult {
  const full = join(repoRoot, HOST_SHIM_GPU_HEADER_FILE);
  if (!existsSync(full)) {
    return {
      ok: false,
      code: "shim-missing",
      os: null,
      message: `shared host shim header '${HOST_SHIM_GPU_HEADER_FILE}' is missing`,
    };
  }
  const buf = readFileSync(full);
  const actualSha = sha256Buf(buf);
  if (buf.length !== PINNED_HOST_SHIM_GPU_HEADER.bytes || actualSha !== PINNED_HOST_SHIM_GPU_HEADER.sha256) {
    return {
      ok: false,
      code: "shim-digest-mismatch",
      os: null,
      message: `shared host shim header '${HOST_SHIM_GPU_HEADER_FILE}' digest mismatch (expected ${PINNED_HOST_SHIM_GPU_HEADER.sha256}, got ${actualSha})`,
    };
  }
  return { ok: true, root_sha256: PINNED_HOST_SHIM_MANIFEST.root_sha256 };
}

export function verifyPinnedHostShimGpuHeaderSha256(gpuHeaderSha256: string): HostShimVerifyResult {
  const normalized = gpuHeaderSha256.startsWith("sha256:")
    ? gpuHeaderSha256.slice("sha256:".length)
    : gpuHeaderSha256;
  if (!HEX64_RE.test(normalized) || normalized !== PINNED_HOST_SHIM_GPU_HEADER.sha256) {
    return {
      ok: false,
      code: "shim-digest-mismatch",
      os: null,
      message: `shared host shim header digest (${gpuHeaderSha256}) disagrees with compiled-in pin (${PINNED_HOST_SHIM_GPU_HEADER.sha256})`,
    };
  }
  return { ok: true, root_sha256: PINNED_HOST_SHIM_MANIFEST.root_sha256 };
}

export function verifyPinnedHostShims(repoRoot: string): HostShimVerifyResult {
  const shimsRes = verifyHostShimManifest(repoRoot, PINNED_HOST_SHIM_MANIFEST);
  if (!shimsRes.ok) return shimsRes;
  return verifyPinnedHostShimGpuHeader(repoRoot);
}

/**
 * Verifies a manifest entry's `source_sha256` (with or without `sha256:` prefix) against
 * the compiled-in `PINNED_HOST_SHIM_MANIFEST` for `os`.
 */
export function verifyPinnedHostShimSourceSha256(
  os: HostShimOs,
  sourceSha256: string,
): HostShimVerifyResult {
  const expected = PINNED_HOST_SHIM_MANIFEST.shims.find((s) => s.os === os) ?? null;
  if (expected === null) {
    return {
      ok: false,
      code: "shim-manifest-invalid",
      os,
      message: `no compiled-in host shim pin for '${os}'`,
    };
  }
  const normalized = sourceSha256.startsWith("sha256:")
    ? sourceSha256.slice("sha256:".length)
    : sourceSha256;
  if (!HEX64_RE.test(normalized) || normalized !== expected.sha256) {
    return {
      ok: false,
      code: "shim-digest-mismatch",
      os,
      message: `host shim source digest for '${os}' (${sourceSha256}) disagrees with compiled-in pin (${expected.sha256})`,
    };
  }
  return { ok: true, root_sha256: PINNED_HOST_SHIM_MANIFEST.root_sha256 };
}
