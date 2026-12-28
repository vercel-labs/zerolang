import assert from "node:assert/strict";
import { test } from "node:test";

import {
  evaluateDeployedHwAttestation,
  type DeployedExecutionPolicy,
  type RuntimeHwAttestation,
} from "../src/verify/hw-attestation.ts";

const IMG = "d".repeat(64);

const X64_POLICY: DeployedExecutionPolicy = {
  require_shstk: true,
  require_ibt: true,
  require_bti: false,
  require_dit: false,
  allowed_loader_profiles: ["guest_exec", "native_kernel"],
};

const ARM64_POLICY: DeployedExecutionPolicy = {
  require_shstk: false,
  require_ibt: false,
  require_bti: true,
  require_dit: true,
  allowed_loader_profiles: ["native_kernel"],
};

const X64_GOOD: RuntimeHwAttestation = {
  arch: "x86_64",
  loader_profile: "guest_exec",
  verified_image_sha256: IMG,
  mapped_buffer_sha256: IMG,
  guard_pages_mapped: true,
  wx_pages_present: false,
  cet_marker_present: true,
  shstk_enforced: true,
  ibt_enforced: true,
  bti_enforced: false,
  dit_enforced: false,
};

test("evaluateDeployedHwAttestation accepts matching helper-buffer digest and live per-arch enforcements", () => {
  const x64Res = evaluateDeployedHwAttestation(X64_GOOD, X64_POLICY);
  assert.equal(x64Res.ok, true, JSON.stringify(x64Res.violations));
  assert.deepEqual(x64Res.live_enforcements, {
    shstk_enforced: true,
    ibt_enforced: true,
    bti_enforced: false,
    dit_enforced: false,
  });

  const armRes = evaluateDeployedHwAttestation(
    {
      ...X64_GOOD,
      arch: "aarch64",
      loader_profile: "native_kernel",
      shstk_enforced: false,
      ibt_enforced: false,
      bti_enforced: true,
      dit_enforced: true,
    },
    ARM64_POLICY,
  );
  assert.equal(armRes.ok, true, JSON.stringify(armRes.violations));
  assert.equal(armRes.live_enforcements.bti_enforced, true);
  assert.equal(armRes.live_enforcements.dit_enforced, true);
});

test("evaluateDeployedHwAttestation negative controls refuse marker-only CET, buffer tamper, missing guard pages, W^X, and emulator bypass", () => {
  const markerOnly = evaluateDeployedHwAttestation(
    { ...X64_GOOD, cet_marker_present: true, shstk_enforced: false },
    X64_POLICY,
  );
  assert.equal(markerOnly.ok, false);
  assert.ok(markerOnly.violations.some((v) => v.includes("shstk_enforced")));

  const tampered = evaluateDeployedHwAttestation(
    { ...X64_GOOD, mapped_buffer_sha256: "e".repeat(64) },
    X64_POLICY,
  );
  assert.equal(tampered.ok, false);
  assert.ok(tampered.violations.some((v) => v.includes("mapped_buffer_sha256")));

  const noGuard = evaluateDeployedHwAttestation({ ...X64_GOOD, guard_pages_mapped: false }, X64_POLICY);
  assert.equal(noGuard.ok, false);

  const wx = evaluateDeployedHwAttestation({ ...X64_GOOD, wx_pages_present: true }, X64_POLICY);
  assert.equal(wx.ok, false);

  const emu = evaluateDeployedHwAttestation({ ...X64_GOOD, loader_profile: "emulator" }, X64_POLICY);
  assert.equal(emu.ok, false);
  assert.ok(emu.violations.some((v) => v.includes("loader_profile")));

  // Even if policy allows emulator loader, emulator cannot claim live CPU SHSTK/IBT enforcement.
  const emuHw = evaluateDeployedHwAttestation(
    { ...X64_GOOD, loader_profile: "emulator", shstk_enforced: true, ibt_enforced: true },
    { ...X64_POLICY, allowed_loader_profiles: ["emulator"] },
  );
  assert.equal(emuHw.ok, false);
  assert.equal(emuHw.live_enforcements.shstk_enforced, false);
  assert.equal(emuHw.live_enforcements.ibt_enforced, false);
});
