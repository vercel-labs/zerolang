/**
 * CI trusted-blob census generator (`P3.2` / `FB2-16`, `A2-09`).
 *
 * Inventories and SHA-256 digests every unproved/trusted binary or runtime blob in the repo:
 *   1. Pinned startup envelopes from `src/templates/templates.ts` (`TEMPLATES`).
 *   2. Native host runtime / launcher templates under `native/`.
 *   3. Audited syscall catalog bundles under `catalog/sys/` and `catalog/sys-arm64/`.
 *
 * Standalone script runnable under Node 24 (`node scripts/trusted-blob-census.ts [--json]`).
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { templateEnvelope, TEMPLATES } from "../src/templates/templates.ts";
import { verifyStartupEnvelope } from "../src/verify/envelope-verify.ts";
import { parseHexSource } from "../src/verify/parse-hex.ts";

export type TrustedBlobKind = "startup_envelope" | "native_runtime" | "audited_syscall_bundle";

export type TrustedBlobEntry = {
  readonly id: string;
  readonly kind: TrustedBlobKind;
  readonly arch: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly proved: boolean;
};

export type TrustedBlobCensusReport = {
  readonly schema: "zerolang-trusted-blob-census-v1";
  readonly total_blobs: number;
  readonly total_bytes: number;
  readonly unproved_blobs: number;
  readonly blocks_mechanized_certified: boolean;
  readonly counts_by_kind: Readonly<Record<TrustedBlobKind, number>>;
  readonly blobs: readonly TrustedBlobEntry[];
};

function sha256Buf(data: Uint8Array | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function buildTrustedBlobCensus(repoRoot: string): TrustedBlobCensusReport {
  const blobs: TrustedBlobEntry[] = [];

  for (let i = 0; i < TEMPLATES.length; i++) {
    const t = TEMPLATES[i]!;
    const env = templateEnvelope(t);
    if (env === null) continue;
    const u8 = Uint8Array.from(env);
    const id = `envelope:${t.target}:${t.name}`;
    const envVerified =
      t.envelope_offset !== null
        ? verifyStartupEnvelope({
            id: `${t.target}:${t.name}`,
            arch: t.target,
            bytes: Array.from(u8),
            expectedLeafRelativeOffset: t.file_offset - t.envelope_offset,
          }).ok
        : false;
    blobs.push({
      id,
      kind: "startup_envelope",
      arch: t.target,
      bytes: u8.length,
      sha256: sha256Buf(u8),
      proved: envVerified,
    });
  }

  const nativeDir = join(repoRoot, "native");
  if (existsSync(nativeDir)) {
    const walk = (dir: string, relPrefix: string): void => {
      const entries = readdirSync(dir).sort();
      for (let i = 0; i < entries.length; i++) {
        const name = entries[i]!;
        const full = join(dir, name);
        const rel = relPrefix.length > 0 ? `${relPrefix}/${name}` : name;
        const st = statSync(full);
        if (st.isDirectory()) {
          walk(full, rel);
        } else if (st.isFile() && /\.(?:c|h|m)$/.test(name)) {
          const buf = readFileSync(full);
          blobs.push({
            id: `native:${rel}`,
            kind: "native_runtime",
            arch: "host",
            bytes: buf.length,
            sha256: sha256Buf(buf),
            proved: false,
          });
        }
      }
    };
    walk(nativeDir, "");
  }

  const sysRoot = join(repoRoot, "catalog/sys");
  if (existsSync(sysRoot)) {
    const bundles = readdirSync(sysRoot).sort();
    for (let i = 0; i < bundles.length; i++) {
      const b = bundles[i]!;
      const bundleContainer = join(sysRoot, b);
      if (!statSync(bundleContainer).isDirectory()) continue;
      for (const [archDir, arch, hexRel] of [
        ["x86_64", "x86_64", "x86_64/code.hex"],
        ["arm64", "aarch64", "aarch64/code.hex"],
      ] as const) {
        const bDir = join(bundleContainer, archDir);
        if (!existsSync(bDir) || !statSync(bDir).isDirectory()) continue;
        const flatHex = join(bDir, "code.hex");
        const hexPath = existsSync(flatHex) ? flatHex : join(bDir, hexRel);
        if (!existsSync(hexPath)) continue;
        const parsed = parseHexSource(readFileSync(hexPath, "utf8"));
        if (!parsed.ok) {
          throw new Error(`failed to parse audited syscall bundle hex at ${hexPath}: ${parsed.error.message}`);
        }
        const execBytes = Uint8Array.from(parsed.source.bytes);
        blobs.push({
          id: `catalog/sys/${b}/${archDir}`,
          kind: "audited_syscall_bundle",
          arch,
          bytes: execBytes.length,
          sha256: sha256Buf(execBytes),
          proved: false,
        });
      }
    }
  }

  blobs.sort((a, b) => a.id.localeCompare(b.id));

  const counts: Record<TrustedBlobKind, number> = {
    startup_envelope: 0,
    native_runtime: 0,
    audited_syscall_bundle: 0,
  };
  let totalBytes = 0;
  let unproved = 0;
  for (let i = 0; i < blobs.length; i++) {
    const b = blobs[i]!;
    counts[b.kind] += 1;
    totalBytes += b.bytes;
    if (!b.proved) unproved += 1;
  }

  return {
    schema: "zerolang-trusted-blob-census-v1",
    total_blobs: blobs.length,
    total_bytes: totalBytes,
    unproved_blobs: unproved,
    blocks_mechanized_certified: unproved > 0,
    counts_by_kind: counts,
    blobs,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const repoRoot = join(import.meta.dirname, "..");
  const report = buildTrustedBlobCensus(repoRoot);
  if (process.argv.includes("--json")) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(
      `trusted-blob-census: ${String(report.total_blobs)} blobs (${String(report.total_bytes)} B), ` +
        `envelopes=${String(report.counts_by_kind.startup_envelope)}, ` +
        `native=${String(report.counts_by_kind.native_runtime)}, ` +
        `sys_bundles=${String(report.counts_by_kind.audited_syscall_bundle)}, ` +
        `unproved=${String(report.unproved_blobs)}\n`,
    );
  }
}
