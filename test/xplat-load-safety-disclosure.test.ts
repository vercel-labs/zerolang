import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { packLinuxPortableElf } from "../src/xplat/pack-linux.ts";
import { PORTABLE_ECHO_X64, parsePilotBytes } from "../src/xplat/portable-pilots.ts";
import { validatePortableReceipt, type PortableReceipt } from "../src/xplat/receipt.ts";
import { runCli } from "./harness.ts";

test("xplat-verify and portable packers explicitly disclose load_safety=unchecked and memory_spatial=stores-only", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-xplat-load-"));
  try {
    // Portable x86-64 core that performs an unchecked NULL-pointer load before calling host_exit(0).
    // 48 31 c0 = xor rax, rax ; 8b 00 = mov eax, [rax] ; 31 ff = xor edi, edi ; e8 e7 ff ff ff = call -0x10 (host_exit)
    const nullReadHex = join(work, "null-read.hex");
    writeFileSync(
      nullReadHex,
      "48 31 c0 ; xor rax, rax\n8b 00 ; mov eax, [rax] (unchecked load)\n31 ff ; xor edi, edi\ne8 e4 ff ff ff ; call host_exit (-0x10)\n",
      "utf8",
    );

    const res = runCli(["xplat-verify", "--isa", "x86_64", "--file", nullReadHex, "--entry", "core-program", "--slots", "host_exit"]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const j = JSON.parse(res.stdout) as Record<string, unknown>;
    assert.equal(j["write_safety"], "proved-in-bounds");
    assert.equal(j["load_safety"], "unchecked", "xplat-verify must explicitly disclose unchecked loads");
    assert.equal(j["memory_spatial"], "stores-only", "xplat-verify must explicitly scope spatial safety to stores-only");

    // Compact mode must also carry both disclosure fields.
    const compactRes = runCli(["xplat-verify", "--isa", "x86_64", "--file", nullReadHex, "--entry", "core-program", "--slots", "host_exit", "--compact"]);
    assert.equal(compactRes.status, 0, compactRes.stdout + compactRes.stderr);
    const jc = JSON.parse(compactRes.stdout) as Record<string, unknown>;
    assert.equal(jc["load_safety"], "unchecked");
    assert.equal(jc["memory_spatial"], "stores-only");

    // Packed Linux portable receipt must carry load_safety=unchecked and memory_spatial=stores-only.
    const packed = packLinuxPortableElf({
      coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
      rodataBytes: [],
      allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots,
    });
    assert.equal(packed.ok, true);
    if (!packed.ok) return;
    assert.equal(packed.receipt.load_safety, "unchecked");
    assert.equal(packed.receipt.memory_spatial, "stores-only");
    assert.equal(validatePortableReceipt(packed.receipt).ok, true);

    // Negative: validatePortableReceipt must reject forged load_safety or memory_spatial claims.
    const forgedLoad = {
      ...packed.receipt,
      load_safety: "proved-in-bounds",
    } as unknown as PortableReceipt;
    assert.equal(validatePortableReceipt(forgedLoad).ok, false, "forged load_safety claim must be rejected");

    const forgedSpatial = {
      ...packed.receipt,
      memory_spatial: "full",
    } as unknown as PortableReceipt;
    assert.equal(validatePortableReceipt(forgedSpatial).ok, false, "forged memory_spatial=full claim must be rejected");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
