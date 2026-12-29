/**
 * Live catalog bundle discovery shared by baseline, shadow-IR, alignment, and
 * CPU-gate test suites so adding or updating a catalog bundle requires no
 * static index edits while keeping full verification coverage across every
 * bundle in `catalog/`.
 */
import { join } from "node:path";
import { discoverCatalogBundleDirs } from "../src/catalog/layout.ts";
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

export function discoverCatalogBundles(root: string): {
  all: DiscoveredCatalogBundle[];
  native: DiscoveredCatalogBundle[];
  wasm: DiscoveredCatalogBundle[];
} {
  const relPaths = discoverCatalogBundleDirs(join(root, "catalog"))
    .map((b) => `catalog/${b.relDir}`)
    .sort();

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
