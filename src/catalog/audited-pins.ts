/**
 * Audited syscall catalog root-pin builder & tamper verifier (`DEF-30` / `DEF-05`, `P0.1e`).
 *
 * Computes a canonical `catalog_root_sha256` over the decoded executable machine bytes of
 * every audited syscall bundle (`catalog/sys/*` and `catalog/sys-arm64/*`) and verifies any
 * candidate catalog directory (including custom `ZERO_CATALOG_DIR` overrides) fail-closed
 * against the pinned manifest:
 *   - Rejects any 1-byte executable mutation in any audited syscall bundle.
 *   - Rejects any missing audited syscall bundle.
 *   - Rejects any unexpected/self-declared custom bundle under `sys/` or `sys-arm64/`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { parseHexSource } from "../verify/parse-hex.ts";

export type AuditedBundlePin = {
  readonly id: string;
  readonly arch: "x86_64" | "aarch64";
  readonly exec_bytes: number;
  readonly exec_sha256: string;
};

export type AuditedCatalogPinManifest = {
  readonly schema: "zerolang-audited-catalog-pins-v1";
  readonly catalog_root_sha256: string;
  readonly bundle_count: number;
  readonly bundles: readonly AuditedBundlePin[];
};

export type AuditedCatalogPinVerifyResult =
  | { readonly ok: true; readonly catalog_root_sha256: string; readonly verified_bundles: number }
  | {
      readonly ok: false;
      readonly code:
        | "catalog-pin-manifest-invalid"
        | "catalog-bundle-missing"
        | "catalog-bundle-unpinned"
        | "catalog-bundle-tampered"
        | "catalog-hex-invalid";
      readonly bundle_id: string | null;
      readonly message: string;
    };

const HEX64_RE = /^[0-9a-f]{64}$/;

function sha256Data(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function computeCatalogRootSha256(bundles: readonly AuditedBundlePin[]): string {
  const canonical = bundles
    .slice()
    .sort((a, b) => compareCodeUnits(a.id, b.id))
    .map((b) => `${b.id}:${b.arch}:${String(b.exec_bytes)}:${b.exec_sha256}`)
    .join("\n");
  return sha256Data(canonical + "\n");
}

function scanAuditedCatalogDir(
  catalogDir: string,
): { readonly ok: true; readonly bundles: AuditedBundlePin[] } | { readonly ok: false; readonly bundle_id: string; readonly message: string } {
  const bundles: AuditedBundlePin[] = [];
  const loadSysBundle = (
    bDir: string,
    id: string,
    arch: "x86_64" | "aarch64",
    hexRel: string,
  ): { readonly ok: true } | { readonly ok: false; readonly bundle_id: string; readonly message: string } => {
    const flatHex = join(bDir, "code.hex");
    const hexPath = existsSync(flatHex) ? flatHex : join(bDir, hexRel);
    if (!existsSync(hexPath)) {
      return { ok: false, bundle_id: id, message: `audited syscall bundle '${id}' missing 'code.hex' or '${hexRel}'` };
    }
    const parsed = parseHexSource(readFileSync(hexPath, "utf8"));
    if (!parsed.ok) {
      return { ok: false, bundle_id: id, message: `audited syscall bundle '${id}' invalid hex: ${parsed.error.message}` };
    }
    const execBytes = Uint8Array.from(parsed.source.bytes);
    if (execBytes.length === 0) {
      return { ok: false, bundle_id: id, message: `audited syscall bundle '${id}' has zero executable bytes` };
    }
    bundles.push({
      id,
      arch,
      exec_bytes: execBytes.length,
      exec_sha256: sha256Data(execBytes),
    });
    return { ok: true };
  };

  const sysDir = join(catalogDir, "sys");
  if (existsSync(sysDir)) {
    const names = readdirSync(sysDir).sort();
    for (let i = 0; i < names.length; i++) {
      const name = names[i]!;
      const bDir = join(sysDir, name);
      if (!statSync(bDir).isDirectory()) continue;
      const x64Sub = join(bDir, "x86_64");
      const armSub = join(bDir, "arm64");
      const isNested =
        (existsSync(x64Sub) &&
          (existsSync(join(x64Sub, "manifest.json")) ||
            existsSync(join(x64Sub, "code.hex")) ||
            existsSync(join(x64Sub, "x86_64", "code.hex")))) ||
        (existsSync(armSub) &&
          (existsSync(join(armSub, "manifest.json")) ||
            existsSync(join(armSub, "code.hex")) ||
            existsSync(join(armSub, "aarch64", "code.hex"))));
      if (isNested) {
        if (existsSync(x64Sub) && statSync(x64Sub).isDirectory()) {
          const r = loadSysBundle(x64Sub, `sys/${name}`, "x86_64", "x86_64/code.hex");
          if (!r.ok) return r;
        }
        if (existsSync(armSub) && statSync(armSub).isDirectory()) {
          const r = loadSysBundle(armSub, `sys-arm64/${name}`, "aarch64", "aarch64/code.hex");
          if (!r.ok) return r;
        }
      } else {
        const r = loadSysBundle(bDir, `sys/${name}`, "x86_64", "x86_64/code.hex");
        if (!r.ok) return r;
      }
    }
  }

  // Legacy fallback for custom flat fixture catalogs with catalog/sys-arm64/
  const legacyArmDir = join(catalogDir, "sys-arm64");
  if (existsSync(legacyArmDir)) {
    const names = readdirSync(legacyArmDir).sort();
    for (let i = 0; i < names.length; i++) {
      const name = names[i]!;
      const bDir = join(legacyArmDir, name);
      if (!statSync(bDir).isDirectory()) continue;
      const r = loadSysBundle(bDir, `sys-arm64/${name}`, "aarch64", "aarch64/code.hex");
      if (!r.ok) return r;
    }
  }

  bundles.sort((a, b) => compareCodeUnits(a.id, b.id));
  return { ok: true, bundles };
}

export function buildAuditedCatalogPins(catalogDir: string): AuditedCatalogPinManifest {
  const scanned = scanAuditedCatalogDir(catalogDir);
  if (!scanned.ok) {
    throw new Error(scanned.message);
  }
  return {
    schema: "zerolang-audited-catalog-pins-v1",
    catalog_root_sha256: computeCatalogRootSha256(scanned.bundles),
    bundle_count: scanned.bundles.length,
    bundles: scanned.bundles,
  };
}

export function verifyAuditedCatalogPins(
  catalogDir: string,
  expected: AuditedCatalogPinManifest,
): AuditedCatalogPinVerifyResult {
  if (
    expected.schema !== "zerolang-audited-catalog-pins-v1" ||
    !HEX64_RE.test(expected.catalog_root_sha256) ||
    !Number.isSafeInteger(expected.bundle_count) ||
    expected.bundle_count <= 0 ||
    expected.bundles.length !== expected.bundle_count
  ) {
    return {
      ok: false,
      code: "catalog-pin-manifest-invalid",
      bundle_id: null,
      message: "expected audited catalog pin manifest is malformed or empty",
    };
  }
  const expById = new Map<string, AuditedBundlePin>();
  for (let i = 0; i < expected.bundles.length; i++) {
    const b = expected.bundles[i]!;
    if (expById.has(b.id) || !HEX64_RE.test(b.exec_sha256) || !Number.isSafeInteger(b.exec_bytes) || b.exec_bytes <= 0) {
      return {
        ok: false,
        code: "catalog-pin-manifest-invalid",
        bundle_id: b.id,
        message: `duplicate or malformed pin entry '${b.id}'`,
      };
    }
    expById.set(b.id, b);
  }
  if (computeCatalogRootSha256(expected.bundles) !== expected.catalog_root_sha256) {
    return {
      ok: false,
      code: "catalog-pin-manifest-invalid",
      bundle_id: null,
      message: "expected catalog_root_sha256 does not match pin entries",
    };
  }

  const scanned = scanAuditedCatalogDir(catalogDir);
  if (!scanned.ok) {
    return {
      ok: false,
      code: "catalog-hex-invalid",
      bundle_id: scanned.bundle_id,
      message: scanned.message,
    };
  }

  const actById = new Map<string, AuditedBundlePin>();
  for (let i = 0; i < scanned.bundles.length; i++) {
    const act = scanned.bundles[i]!;
    actById.set(act.id, act);
    const exp = expById.get(act.id);
    if (exp === undefined) {
      return {
        ok: false,
        code: "catalog-bundle-unpinned",
        bundle_id: act.id,
        message: `unpinned/self-declared audited syscall bundle '${act.id}' refused`,
      };
    }
    if (act.arch !== exp.arch || act.exec_bytes !== exp.exec_bytes || act.exec_sha256 !== exp.exec_sha256) {
      return {
        ok: false,
        code: "catalog-bundle-tampered",
        bundle_id: act.id,
        message: `audited syscall bundle '${act.id}' executable digest mismatch (expected ${exp.exec_sha256}, got ${act.exec_sha256})`,
      };
    }
  }

  for (const expId of expById.keys()) {
    if (!actById.has(expId)) {
      return {
        ok: false,
        code: "catalog-bundle-missing",
        bundle_id: expId,
        message: `pinned audited syscall bundle '${expId}' missing from catalog`,
      };
    }
  }

  return {
    ok: true,
    catalog_root_sha256: expected.catalog_root_sha256,
    verified_bundles: scanned.bundles.length,
  };
}
