import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const ETH_STDLIB_BUNDLES = [
  "eth/arp_opcode_be@0.0.0",
  "eth/ethertype_kind@0.0.0",
  "eth/frame_ethertype_be@0.0.0",
  "eth/frame_header_len@0.0.0",
  "eth/frame_inner_ethertype_be@0.0.0",
  "eth/frame_min_len_ok@0.0.0",
  "eth/is_arp_ipv4_eth@0.0.0",
  "eth/is_eth2_type@0.0.0",
  "eth/is_vlan_tpid@0.0.0",
  "eth/mac_is_broadcast@0.0.0",
  "eth/mac_is_local_admin@0.0.0",
  "eth/mac_is_multicast@0.0.0",
  "eth/mac_is_zero@0.0.0",
  "eth/vlan_dei_of@0.0.0",
  "eth/vlan_pcp_of@0.0.0",
  "eth/vlan_tci_pack@0.0.0",
  "eth/vlan_vid_of@0.0.0",
  "eth/vlan_vid_valid@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 18 Ethernet/VLAN/ARP stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of ETH_STDLIB_BUNDLES) {
    const slash = rel.indexOf("/");
    const area = rel.slice(0, slash);
    const rest = rel.slice(slash + 1);
    for (const suffix of ARCH_SUFFIXES) {
      const ref = `${area}${suffix}/${rest}`;
      allRefs.push(ref);
      const dir = resolveCatalogRef(ref);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of allRefs) {
    if (ref.includes("-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
