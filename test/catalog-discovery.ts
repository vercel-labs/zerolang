/**
 * Live catalog bundle discovery shared by baseline, shadow-IR, alignment, and
 * CPU-gate test suites so adding or updating a catalog bundle requires no
 * static index edits while keeping full verification coverage across every
 * bundle in `catalog/`.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { readCatalogContract } from "./harness.ts";

export type DiscoveredCatalogBundle = {
  path: string;
  id: string;
  target: string;
  isa_profile: string;
  verification_mode: string;
  wasm_features: string[];
  isWasm: boolean;
};

function walkCatalogDirs(absDir: string, relDir: string, out: string[]): void {
  const entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const childAbs = join(absDir, entry.name);
    const childRel = `${relDir}/${entry.name}`;
    if (existsSync(join(childAbs, "manifest.json")) && existsSync(join(childAbs, "contract.json"))) {
      out.push(childRel);
    } else {
      walkCatalogDirs(childAbs, childRel, out);
    }
  }
}

export function discoverCatalogBundles(root: string): {
  all: DiscoveredCatalogBundle[];
  native: DiscoveredCatalogBundle[];
  wasm: DiscoveredCatalogBundle[];
} {
  const relPaths: string[] = [];
  walkCatalogDirs(join(root, "catalog"), "catalog", relPaths);
  relPaths.sort();

  const all: DiscoveredCatalogBundle[] = [];
  const native: DiscoveredCatalogBundle[] = [];
  const wasm: DiscoveredCatalogBundle[] = [];

  for (const rel of relPaths) {
    const raw = readCatalogContract(join(root, rel)) as {
      schema?: string;
      id?: string;
      target?: string;
      isa_profile?: string;
      verification_mode?: string;
      wasm_features?: string[];
    };
    const isWasm = raw.schema === "zerolang-wasm-contract-v1";
    const item: DiscoveredCatalogBundle = {
      path: rel,
      id: raw.id ?? rel,
      target: raw.target ?? "",
      isa_profile: raw.isa_profile ?? "",
      verification_mode: raw.verification_mode ?? "self_verified",
      wasm_features: Array.isArray(raw.wasm_features) ? raw.wasm_features : [],
      isWasm,
    };
    all.push(item);
    if (isWasm) wasm.push(item);
    else native.push(item);
  }

  return { all, native, wasm };
}

export function verifyLeafProfileForBundle(bundle: Pick<DiscoveredCatalogBundle, "target" | "isa_profile">): string {
  if (bundle.isa_profile === "zerolang-catalog-v1") {
    return bundle.target === "linux-aarch64" ? "zerolang-leaf-arm64-v1" : "zerolang-leaf-v1";
  }
  return bundle.isa_profile;
}

export function expectedCatalogVerifyCode(bundle: Pick<DiscoveredCatalogBundle, "verification_mode">): string {
  return bundle.verification_mode === "audited_syscall_primitive" ? "audited-syscall-verified" : "verified";
}
