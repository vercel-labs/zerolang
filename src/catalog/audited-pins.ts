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

/**
 * Compiled-in release pins for all 37 audited syscall primitives (`DEF-05` / `P0.1e`).
 * Verified fail-closed against `catalog/sys/*` in `test/catalog-audited-pins.test.ts`.
 */
export const PINNED_AUDITED_CATALOG_MANIFEST: AuditedCatalogPinManifest = {
  schema: "zerolang-audited-catalog-pins-v1",
  catalog_root_sha256: "ff4a53406bbb98ecf60bc6095af185d33efd4acfd6f968b0b83d937359d3df8f",
  bundle_count: 37,
  bundles: [
    { id: "sys-arm64/close@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "f5e7e1085df174e99431d3498af809cb1e106c3b2ff83e225082efaa53e536b4" },
    { id: "sys-arm64/exit@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "1933f1f40b414a9ff84a71c587fb51a4e8498b66bf0923021687774de0d7f63e" },
    { id: "sys-arm64/fstat@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "10c1febb584bd7db9c6e5156a7917b5d194a142a7614d2334bac2ebe80290527" },
    { id: "sys-arm64/futex_wait@0.0.0", arch: "aarch64", exec_bytes: 32, exec_sha256: "b753880fe4a3407460c2c3138e90cb32424da3c9a13266a85e8b1abc768d6938" },
    { id: "sys-arm64/futex_wake@0.0.0", arch: "aarch64", exec_bytes: 44, exec_sha256: "801854c2b06b3f37dfa9540d74885425c33c895453aaf9e80fea8ad0ce359bdc" },
    { id: "sys-arm64/getcwd@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "5ed5e9f05254d5b39cc8702509c050bbdfb499142186b36e8a257464f8e79462" },
    { id: "sys-arm64/getdents64@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "0a6fff9276c40ead9a0f70bfae6b099f61dc8182b5fd937e5221a42a2b8635cb" },
    { id: "sys-arm64/mmap@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "5219bf49452046106d4bfc398e65a665e4a0b923c863dd3053fc038a488e6dd0" },
    { id: "sys-arm64/mmap_guarded@0.0.0", arch: "aarch64", exec_bytes: 28, exec_sha256: "b85c74f39eea8cb97c0c77ae74d0d727bb798aa23afcc02c4fa9fc8e857e30fa" },
    { id: "sys-arm64/mprotect_guarded@0.0.0", arch: "aarch64", exec_bytes: 52, exec_sha256: "cc0ed9deb213b06ef1e32aa5b02bafbac6d4eb03bbe673c785a4fe4648acc8c8" },
    { id: "sys-arm64/munmap@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "0bdb6f2fe6c8aab24f12e7d6f0045c356a12a4913ea3c50ed2c9257bc1c38135" },
    { id: "sys-arm64/newfstatat@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "e056d839ce1f31e67b7067a5089ae96e5c86f7a8fefcc8499d045f80366d3380" },
    { id: "sys-arm64/openat@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "64d471ba5aaf7d1694a011871936c246b8c67ab47598ae0467e6786a885c6d36" },
    { id: "sys-arm64/read@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "1547d835257ccbdf2ac984a164944692d79d35140bb950ec99031e137b3a2060" },
    { id: "sys-arm64/seccomp_install@0.0.0", arch: "aarch64", exec_bytes: 72, exec_sha256: "42c7d313019a20034e62b7fe9ee79287dd11201a3f44f973244a172ec20b5af6" },
    { id: "sys-arm64/spawn_worker@0.0.0", arch: "aarch64", exec_bytes: 212, exec_sha256: "3b2a268165dd5f717302e6599aeb999b99ab3d1bdef9deccd2b23ccdc198d28f" },
    { id: "sys-arm64/write@0.0.0", arch: "aarch64", exec_bytes: 12, exec_sha256: "08b41e1a427541832b015083fd97cef65c64e0b748398ffe4025d870dc7d9688" },
    { id: "sys-arm64/write_all@0.0.0", arch: "aarch64", exec_bytes: 80, exec_sha256: "31508bb4cbcd4844f327ded5f4d560401dd61400612b55df798dd26e3013ebb5" },
    { id: "sys/close@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "2fc665698dc94769ca8e7001790e643c9c3626014350e439e3e08a3b0e8fc575" },
    { id: "sys/exit@0.0.0", arch: "x86_64", exec_bytes: 9, exec_sha256: "baa568139ad465fc2c2ece0abf70d88dfd76ce46d8298fb6daf6d1282aca24b2" },
    { id: "sys/fstat@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "b5c249ef2fd22cb8bb8f9f26bf024b5d48f513fd63c838787f3433a13b2f7ab2" },
    { id: "sys/futex_wait@0.0.0", arch: "x86_64", exec_bytes: 18, exec_sha256: "4e283207aeca712d55ed8871fd9df030640d85a256f086337ffb7fcc59d785ae" },
    { id: "sys/futex_wake@0.0.0", arch: "x86_64", exec_bytes: 28, exec_sha256: "9801301a241bc54ca0855cca2d5693b7897706960175c2ed6ec31ee8c3ebeb28" },
    { id: "sys/getcwd@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "81cf2f150ade7398a04ccf72198d5c867292779c20377a03a4952c4d08e98162" },
    { id: "sys/getdents64@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "1031cd0df5219d15fb323d63c374c2466230a01a2ce4d505facadd5162e7d227" },
    { id: "sys/mmap@0.0.0", arch: "x86_64", exec_bytes: 11, exec_sha256: "e747146bd640edbe65643ab9fbc1f17287aba2e10299ccd64203c49c4eb59fa9" },
    { id: "sys/mmap_guarded@0.0.0", arch: "x86_64", exec_bytes: 29, exec_sha256: "e2cbc5fe17bdfd12329161eea7049a72fc6ee9c558a1639f0af3342134ae077b" },
    { id: "sys/mprotect_guarded@0.0.0", arch: "x86_64", exec_bytes: 47, exec_sha256: "74e60ac004fc879d83911e56033f2d9a09acccffb0a4604c12ad77967a86f57e" },
    { id: "sys/munmap@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "f6aa8ca2d8fefd2a569b77e8c6c7c612bcf736bb42c9714c3871f4f09d16a952" },
    { id: "sys/newfstatat@0.0.0", arch: "x86_64", exec_bytes: 11, exec_sha256: "011f161675ed10a135517ab1082ecbd13c37e7fe042a1aca183774c1c95a8352" },
    { id: "sys/open@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "b6fb7cd0f1272eaed16cb18673728744746a4dac485be0df8ff20d4010372dca" },
    { id: "sys/openat@0.0.0", arch: "x86_64", exec_bytes: 11, exec_sha256: "28ea871fdc0f8d02022dfdffa4a8a9599a899c18cdef73427c6a2c1481eb8ebd" },
    { id: "sys/read@0.0.0", arch: "x86_64", exec_bytes: 5, exec_sha256: "7e0e8183545eef957dbcc2b8e7d0e539de1da5a6f05c657e81ffe70283a69955" },
    { id: "sys/seccomp_install@0.0.0", arch: "x86_64", exec_bytes: 64, exec_sha256: "7dfd757347441fdc134e1a03b6dd9b5ec0859d1c7b2d14ffd4b57e11bc76d31a" },
    { id: "sys/spawn_worker@0.0.0", arch: "x86_64", exec_bytes: 247, exec_sha256: "c9dc44feb73703267b2c5157e2183f0b71702d1902e541e5589a173c8f08bcda" },
    { id: "sys/write@0.0.0", arch: "x86_64", exec_bytes: 8, exec_sha256: "b1765bd56b21a0a6a391fd1c575fdfea59757aa3cdf745be3b4ea4189aee0177" },
    { id: "sys/write_all@0.0.0", arch: "x86_64", exec_bytes: 52, exec_sha256: "cf413979cddcf9b7ef8c0df006e7fcc6ce5761703b132a6cafa6b6ff316650f4" },
  ],
};

const PINNED_AUDITED_BY_ID: ReadonlyMap<string, AuditedBundlePin> = new Map<string, AuditedBundlePin>(
  PINNED_AUDITED_CATALOG_MANIFEST.bundles.map((b) => [b.id, b]),
);

export type AuditedBundlePinCheckResult =
  | { readonly ok: true; readonly pin: AuditedBundlePin }
  | {
      readonly ok: false;
      readonly code: "catalog-bundle-unpinned" | "catalog-bundle-tampered";
      readonly message: string;
    };

/**
 * Verifies a single candidate `audited_syscall_primitive` bundle against the compiled-in
 * `PINNED_AUDITED_CATALOG_MANIFEST`. Refuses self-declared custom syscall primitives and
 * 1-byte executable mutations even when loaded via a custom `ZERO_CATALOG_DIR`.
 */
export function verifyAuditedBundlePin(input: {
  readonly id: string;
  readonly version: string;
  readonly target: string;
  readonly bytes: readonly number[];
}): AuditedBundlePinCheckResult {
  const key = `${input.id}@${input.version}`;
  const expected = PINNED_AUDITED_BY_ID.get(key);
  if (expected === undefined) {
    return {
      ok: false,
      code: "catalog-bundle-unpinned",
      message: `unpinned audited syscall primitive '${key}' is refused against compiled catalog root ${PINNED_AUDITED_CATALOG_MANIFEST.catalog_root_sha256}`,
    };
  }
  const arch: "x86_64" | "aarch64" | null =
    input.target === "linux-x86_64" ? "x86_64" : input.target === "linux-aarch64" ? "aarch64" : null;
  const actualSha = sha256Data(Uint8Array.from(input.bytes));
  if (arch !== expected.arch || input.bytes.length !== expected.exec_bytes || actualSha !== expected.exec_sha256) {
    return {
      ok: false,
      code: "catalog-bundle-tampered",
      message: `audited syscall primitive '${key}' does not match compiled-in pin (expected ${expected.arch}/${String(expected.exec_bytes)}B/${expected.exec_sha256}, got ${arch ?? input.target}/${String(input.bytes.length)}B/${actualSha})`,
    };
  }
  return { ok: true, pin: expected };
}
