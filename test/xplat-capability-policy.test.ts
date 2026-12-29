import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DARWIN_NO_SEATBELT_ISOLATION_BOUNDARY,
  DARWIN_SEATBELT_ISOLATION_BOUNDARY,
  HOST_ABI_SLOTS,
  LINUX_ISOLATION_BOUNDARY,
  PORTABLE_CAT_ARM64,
  WIN32_ISOLATION_BOUNDARY,
  buildDarwinSeatbeltProfile,
  classifyHostSlotCapability,
  deriveDarwinSeatbeltOptions,
  parseArm64PilotBytes,
  resolveXplatCapabilityPolicy,
  runDarwinPortableNative,
} from "../src/xplat/index.ts";

test("classifyHostSlotCapability covers all 33 active HOST_ABI_SLOTS with zero gaps and rejects unknown slots", () => {
  assert.equal(HOST_ABI_SLOTS.length, 33);
  const counts = { core: 0, "core-ext": 0, ipc: 0, "fs-ro": 0, "fs-rw": 0, net: 0 };
  for (const slot of HOST_ABI_SLOTS) {
    const kind = classifyHostSlotCapability(slot.name);
    assert.notEqual(kind, null, `slot '${slot.name}' must have an explicit capability classification`);
    if (kind !== null) counts[kind]++;
  }
  assert.equal(counts.core, 9);
  assert.equal(counts["core-ext"], 3);
  assert.equal(counts.ipc, 3);
  assert.equal(counts["fs-ro"], 7);
  assert.equal(counts["fs-rw"], 7);
  assert.equal(counts.net, 4);
  assert.equal(counts.core + counts["core-ext"] + counts.ipc + counts["fs-ro"] + counts["fs-rw"] + counts.net, 33);
  assert.equal(classifyHostSlotCapability("host_not_a_real_slot"), null);
});

test("resolveXplatCapabilityPolicy enforces Linux per-slot syscalls, operator grants, and fail-closed refusals", () => {
  // Core-only slots pass with zero grants and exact minimal startup+IO syscalls.
  const coreOnly = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_read", "host_write"],
    enforceGrants: true,
  });
  assert.equal(coreOnly.ok, true);
  if (coreOnly.ok) {
    assert.equal(coreOnly.isolationBoundary.id, LINUX_ISOLATION_BOUNDARY.id);
    assert.equal(coreOnly.isolationBoundary.enforcesOsIoSandbox, true);
    assert.equal(coreOnly.linuxRequiresOutputDir, false);
    assert.equal(coreOnly.linuxRequiresNetns, false);
    assert.deepEqual(coreOnly.missingGrants, []);
    assert.ok(coreOnly.linuxSyscalls !== undefined && coreOnly.linuxSyscalls.includes("read"));
    assert.ok(coreOnly.linuxSyscalls !== undefined && coreOnly.linuxSyscalls.includes("write"));
    assert.ok(coreOnly.linuxSyscalls !== undefined && !coreOnly.linuxSyscalls.includes("socket"));
  }

  // Networking slot refused when `enforceGrants: true` and `net` grant is missing; succeeds when granted.
  const ungrantedNet = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_tcp_listen"],
    enforceGrants: true,
  });
  assert.equal(ungrantedNet.ok, false);
  if (!ungrantedNet.ok) {
    assert.ok(ungrantedNet.missingGrants?.includes("net"));
  }

  const grantedNet = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_tcp_listen"],
    grants: ["net"],
    enforceGrants: true,
  });
  assert.equal(grantedNet.ok, true);
  if (grantedNet.ok) {
    assert.equal(grantedNet.linuxRequiresNetns, true);
    assert.ok(grantedNet.linuxSyscalls !== undefined && grantedNet.linuxSyscalls.includes("socket"));
    assert.ok(grantedNet.linuxSyscalls !== undefined && grantedNet.linuxSyscalls.includes("listen"));
  }

  // Writable FS slot requires `fs-rw` under `enforceGrants: true`.
  const ungrantedFs = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_mkdir"],
    enforceGrants: true,
  });
  assert.equal(ungrantedFs.ok, false);

  const grantedFs = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_mkdir"],
    grants: ["fs-rw"],
    enforceGrants: true,
  });
  assert.equal(grantedFs.ok, true);
  if (grantedFs.ok) {
    assert.equal(grantedFs.linuxRequiresOutputDir, true);
  }

  // Unknown and duplicate slots fail closed.
  const badUnknown = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_unknown"],
  });
  assert.equal(badUnknown.ok, false);
  if (!badUnknown.ok) assert.equal(badUnknown.code, "host-slot-unknown");

  const badDup = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_exit"],
  });
  assert.equal(badDup.ok, false);
  if (!badDup.ok) assert.equal(badDup.code, "host-slot-duplicate");

  // linux-aarch64 derives native AArch64 Linux syscalls (`mkdirat`, never legacy x86-64 `mkdir`).
  const arm64Linux = resolveXplatCapabilityPolicy({
    target: "linux-aarch64",
    allowedHostSlots: ["host_exit", "host_mkdir"],
  });
  assert.equal(arm64Linux.ok, true);
  if (arm64Linux.ok) {
    assert.ok(arm64Linux.linuxSyscalls?.includes("mkdirat"));
    assert.equal(arm64Linux.linuxSyscalls?.includes("mkdir"), false);
  }

  // EVERY ONE of all 33 HOST_ABI_SLOTS (including host_poll_*) passes Linux x86-64 AND
  // Linux AArch64 grant enforcement when supplied with its advertised `requiredGrants`!
  for (const linuxTarget of ["linux-x86_64", "linux-aarch64"] as const) {
    for (const slot of HOST_ABI_SLOTS) {
      const slots = slot.name === "host_exit" ? ["host_exit"] : ["host_exit", slot.name];
      const probe = resolveXplatCapabilityPolicy({
        target: linuxTarget,
        allowedHostSlots: slots,
      });
      assert.equal(probe.ok, true, `probe failed for ${linuxTarget} slot ${slot.name}`);
      if (!probe.ok) continue;
      const enforced = resolveXplatCapabilityPolicy({
        target: linuxTarget,
        allowedHostSlots: slots,
        grants: probe.capabilities.requiredGrants,
        enforceGrants: true,
      });
      assert.equal(
        enforced.ok,
        true,
        `${linuxTarget} slot ${slot.name} must pass Linux enforceGrants with advertised grants [${probe.capabilities.requiredGrants.join(",")}]` +
          (enforced.ok ? "" : ` (got ${enforced.code}: ${enforced.message})`),
      );
    }
  }
  const pollWithIpc = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: ["host_exit", "host_poll_create", "host_poll_ctl", "host_poll_wait"],
    grants: ["ipc"],
    enforceGrants: true,
  });
  assert.equal(pollWithIpc.ok, true);
});

test("deriveDarwinSeatbeltOptions enforces least-privilege Seatbelt rules, RO downgrade, and fail-closed grants", () => {
  const bin = "/tmp/zl-darwin-run/portable.macho";

  // 1. Core-only slots strip over-granted allowDir, allowReadOnlyDir, and allowLoopbackNet.
  const coreStripped = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_read", "host_write"],
    allowDir: "/tmp/work",
    allowReadOnlyDir: "/tmp/ro",
    allowLoopbackNet: true,
  });
  assert.equal(coreStripped.ok, true);
  if (coreStripped.ok) {
    assert.equal(coreStripped.options.allowDir, undefined);
    assert.equal(coreStripped.options.allowReadOnlyDir, undefined);
    assert.equal(coreStripped.options.allowLoopbackNet, undefined);
    assert.equal(coreStripped.profile.includes("file-write*"), false);
    assert.equal(coreStripped.profile.includes("network*"), false);
  }

  // 2. Read-only FS slots downgrade allowDir -> allowReadOnlyDir (file-read* only, NO file-write*!).
  const fsRo = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_stat", "host_dir_open", "host_dir_read", "host_dir_close"],
    allowDir: "/tmp/fixture",
  });
  assert.equal(fsRo.ok, true);
  if (fsRo.ok) {
    assert.equal(fsRo.options.allowDir, undefined);
    assert.equal(fsRo.options.allowReadOnlyDir, "/tmp/fixture");
    assert.ok(fsRo.profile.includes('(allow file-read* (subpath "/tmp/fixture"))'));
    assert.equal(fsRo.profile.includes("file-write*"), false);
  }

  // 3. Writable FS slots emit file-read* file-write* when allowDir granted, and fail closed without allowDir.
  const fsRwMissing = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_mkdir"],
  });
  assert.equal(fsRwMissing.ok, false);
  if (!fsRwMissing.ok) assert.equal(fsRwMissing.code, "seatbelt-dir-grant-required");

  const fsRwOk = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_mkdir"],
    allowDir: "/tmp/out",
  });
  assert.equal(fsRwOk.ok, true);
  if (fsRwOk.ok) {
    assert.equal(fsRwOk.options.allowDir, "/tmp/out");
    assert.ok(fsRwOk.profile.includes('(allow file-read* file-write* (subpath "/tmp/out"))'));
  }

  // Review regression (r5060028978): writable FS slots preserve a separate allowReadOnlyDir alongside allowDir!
  const fsRwPlusRo = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_open", "host_mkdir"],
    allowDir: "/tmp/out",
    allowReadOnlyDir: "/tmp/fixture",
  });
  assert.equal(fsRwPlusRo.ok, true);
  if (fsRwPlusRo.ok) {
    assert.equal(fsRwPlusRo.options.allowDir, "/tmp/out");
    assert.equal(fsRwPlusRo.options.allowReadOnlyDir, "/tmp/fixture");
    assert.ok(fsRwPlusRo.profile.includes('(allow file-read* (subpath "/tmp/fixture"))'));
    assert.ok(fsRwPlusRo.profile.includes('(allow file-read* file-write* (subpath "/tmp/out"))'));
  }

  // 4. Networking slots fail closed without net grant, and emit localhost-only rules when granted.
  const netMissing = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_tcp_listen", "host_poll_wait"],
  });
  assert.equal(netMissing.ok, false);
  if (!netMissing.ok) assert.equal(netMissing.code, "seatbelt-net-grant-required");

  const netOk = deriveDarwinSeatbeltOptions({
    binaryPath: bin,
    allowedHostSlots: ["host_exit", "host_tcp_listen", "host_poll_wait"],
    grants: ["net"],
  });
  assert.equal(netOk.ok, true);
  if (netOk.ok) {
    assert.equal(netOk.options.allowLoopbackNet, true);
    assert.ok(netOk.profile.includes('(allow network* (local ip "localhost:*"))'));
    assert.ok(netOk.profile.includes('(allow network* (remote ip "localhost:*"))'));
  }

  // 5. Path injection in allowReadOnlyDir / allowDir / binaryPath fails closed.
  const badRo = buildDarwinSeatbeltProfile({
    binaryPath: bin,
    allowReadOnlyDir: '/tmp/bad")(allow default)',
  });
  assert.equal(badRo.ok, false);
  if (!badRo.ok) assert.equal(badRo.code, "unsafe-seatbelt-path");

  // 6. resolveXplatCapabilityPolicy reports exact Darwin Seatbelt vs no-Seatbelt boundaries.
  const darwinSb = resolveXplatCapabilityPolicy({
    target: "darwin-aarch64",
    allowedHostSlots: ["host_exit", "host_read", "host_write"],
    seatbelt: true,
    seatbeltBinaryPath: bin,
  });
  assert.equal(darwinSb.ok, true);
  if (darwinSb.ok) {
    assert.equal(darwinSb.isolationBoundary.id, DARWIN_SEATBELT_ISOLATION_BOUNDARY.id);
    assert.equal(darwinSb.isolationBoundary.enforcesOsIoSandbox, true);
    assert.ok(darwinSb.darwinSeatbelt !== undefined);
  }

  const darwinNoSb = resolveXplatCapabilityPolicy({
    target: "darwin-aarch64",
    allowedHostSlots: ["host_exit", "host_read", "host_write"],
    seatbelt: false,
  });
  assert.equal(darwinNoSb.ok, true);
  if (darwinNoSb.ok) {
    assert.equal(darwinNoSb.isolationBoundary.id, DARWIN_NO_SEATBELT_ISOLATION_BOUNDARY.id);
    assert.equal(darwinNoSb.isolationBoundary.enforcesOsIoSandbox, false);
  }

  // 7. runDarwinPortableNative fails closed on ungranted net / fs slots under Seatbelt on every host.
  const coreBytes = parseArm64PilotBytes(PORTABLE_CAT_ARM64);
  const netRefused = runDarwinPortableNative({
    coreBytes,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_tcp_listen"],
    sandbox: true,
  });
  assert.equal(netRefused.ok, false);
  assert.match(netRefused.error ?? "", /seatbelt-net-grant-required/);

  const fsRefused = runDarwinPortableNative({
    coreBytes,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_mkdir"],
    sandbox: true,
  });
  assert.equal(fsRefused.ok, false);
  assert.match(fsRefused.error ?? "", /seatbelt-dir-grant-required/);

  const badDirRefused = runDarwinPortableNative({
    coreBytes,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_mkdir"],
    sandbox: true,
    sandboxAllowDir: "/tmp/../escape",
  });
  assert.equal(badDirRefused.ok, false);
  assert.match(badDirRefused.error ?? "", /unsafe-seatbelt-path/);
});

test("resolveXplatCapabilityPolicy explicitly attests Windows Job Object + ACG non-IO-sandbox boundary", () => {
  for (const target of ["win32-x86_64", "win32-aarch64"] as const) {
    const coreRes = resolveXplatCapabilityPolicy({
      target,
      allowedHostSlots: ["host_exit", "host_read", "host_write"],
      enforceGrants: true,
    });
    assert.equal(coreRes.ok, true);
    if (coreRes.ok) {
      assert.equal(coreRes.isolationBoundary.id, WIN32_ISOLATION_BOUNDARY.id);
      assert.equal(coreRes.isolationBoundary.enforcesOsIoSandbox, false);
      assert.equal(coreRes.isolationBoundary.enforcesCodeIntegrity, true);
      assert.equal(coreRes.isolationBoundary.enforcesResourceLimits, true);
      assert.match(coreRes.isolationBoundary.summary, /not an OS filesystem\/network I\/O sandbox/i);
    }

    const ungranted = resolveXplatCapabilityPolicy({
      target,
      allowedHostSlots: ["host_exit", "host_tcp_listen"],
      enforceGrants: true,
    });
    assert.equal(ungranted.ok, false);
    if (!ungranted.ok) {
      assert.equal(ungranted.code, "xplat-grant-required");
      assert.deepEqual(ungranted.missingGrants, ["net"]);
    }

    const granted = resolveXplatCapabilityPolicy({
      target,
      allowedHostSlots: ["host_exit", "host_tcp_listen"],
      grants: ["net"],
      enforceGrants: true,
    });
    assert.equal(granted.ok, true);
  }
});
