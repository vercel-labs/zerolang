import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const MQTT_STDLIB_ROUTINES = [
  "connack_rc_is_error",
  "connect_flags_valid",
  "fixed_flags_valid",
  "has_packet_id",
  "make_publish_byte0",
  "packet_type",
  "packet_type_valid",
  "proto_level_valid",
  "publish_dup",
  "publish_retain",
  "qos_of",
  "rem_len_bytes",
  "rem_len_decode",
  "rem_len_encode",
  "rem_len_encoded_size",
  "sub_opts_valid",
  "write_pingreq",
  "write_pingresp",
] as const;

const MQTT_STDLIB_REFS = MQTT_STDLIB_ROUTINES.flatMap((name) => [
  `mqtt/${name}@0.0.0`,
  `mqtt-arm64/${name}@0.0.0`,
  `mqtt-wasm/${name}@0.0.0`,
]);

test("all 54 mqtt stdlib bundles (18 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of MQTT_STDLIB_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("mqtt-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed: ${JSON.stringify(qual.entries.filter((e) => e.status !== "qualified").slice(0, 5))}`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of MQTT_STDLIB_REFS) {
    if (ref.startsWith("mqtt-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
