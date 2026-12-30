import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

const STDLIB_EMAIL_BUNDLES: readonly string[] = [
  "catalog/email/angle_addr_end_off@0.0.0",
  "catalog/email/angle_addr_off@0.0.0",
  "catalog/email/at_split_off@0.0.0",
  "catalog/email/domain_valid@0.0.0",
  "catalog/email/header_colon_off@0.0.0",
  "catalog/email/is_atext@0.0.0",
  "catalog/email/local_part_valid@0.0.0",
  "catalog/email/plus_tag_off@0.0.0",
  "catalog/email/smtp_is_multiline@0.0.0",
  "catalog/email/smtp_reply_code@0.0.0",
];

type ArchKind = "x86_64" | "arm64" | "wasm32";
type CallArg = { kind: "buf"; index: number } | { kind: "int"; value: number };

function isHostUnavailable(error: string): boolean {
  return (
    error === "unsupported-host" ||
    error === "guest-exec-missing" ||
    error === "host-arch-mismatch" ||
    error === "unprivileged-userns-blocked" ||
    error === "seccomp-unavailable" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Available: boolean | null = null;

function activeArches(): readonly ArchKind[] {
  if (cachedX64Available === null) {
    const reply = runGuest({
      code: Uint8Array.from([0x31, 0xc0, 0xc3]),
      stdin: new Uint8Array(0),
      limits: GUEST_LIMITS,
      maxInput: 4096,
      trace: false,
      maxSteps: 0,
      unverified: true,
      requireNamespaces: true,
      targetArch: "linux-x86_64",
    });
    if (reply.error === "" && reply.run.outcome === "returned") {
      cachedX64Available = true;
    } else if (isHostUnavailable(reply.error)) {
      cachedX64Available = false;
    } else {
      assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
    }
  }
  return cachedX64Available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];
}

function loadCode(relBundle: string, arch: ArchKind): Uint8Array {
  const relHex = `${relBundle}/${arch}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
}

function packBuffers(buffers: readonly Uint8Array[], baseOffset = 0): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = baseOffset;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(Math.max(total, 64));
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function callRoutine(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  buffers: readonly Uint8Array[],
  args: readonly CallArg[],
): number {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const { image, offsets } = packBuffers(buffers, 16);
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true, `wasm decode failed for ${relBundle}`);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true, `wasm instantiate failed for ${relBundle}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wArgs: WasmValue[] = args.map((a) =>
      a.kind === "buf" ? i32Val(offsets[a.index]!) : i32Val(a.value),
    );
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${relBundle}: ${res.status}`);
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }

  const { image, offsets } = packBuffers(buffers, 0);
  const regNames = arch === "arm64" ? ["x0", "x1", "x2"] : ["rdi", "rsi", "rdx"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] =
      a.kind === "buf"
        ? `input+0x${offsets[a.index]!.toString(16)}`
        : "0x" + BigInt.asUintN(64, BigInt(a.value)).toString(16);
  }
  const reply = runGuest({
    code,
    stdin: image,
    limits: GUEST_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${relBundle}/${arch} guest error: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${relBundle}/${arch} outcome: ${reply.run.outcome}`);
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

test("stdlib email: all 10 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const rel of STDLIB_EMAIL_BUNDLES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("stdlib email: end-to-end RFC 5322 header, angle-addr, local-part, domain, and SMTP reply parity", () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const hdr = enc.encode("From: Alice Smith <alice.smith+alerts@mx-1.example.com>");
  const smtpCont = enc.encode("250-PIPELINING\r\n");
  const smtpFinal = enc.encode("250 OK\r\n");

  for (const arch of activeArches()) {
    const colonOff = callRoutine(arch, "catalog/email/header_colon_off@0.0.0", "header_colon_off", [hdr], [
      { kind: "buf", index: 0 },
      { kind: "int", value: hdr.length },
    ]);
    assert.equal(colonOff, 4, `${arch}: header_colon_off`);
    assert.equal(dec.decode(hdr.slice(0, colonOff)), "From");

    const val = hdr.slice(colonOff + 1);
    const addrStart = callRoutine(arch, "catalog/email/angle_addr_off@0.0.0", "angle_addr_off", [val], [
      { kind: "buf", index: 0 },
      { kind: "int", value: val.length },
    ]);
    const addrEnd = callRoutine(arch, "catalog/email/angle_addr_end_off@0.0.0", "angle_addr_end_off", [val], [
      { kind: "buf", index: 0 },
      { kind: "int", value: val.length },
    ]);
    assert.ok(addrStart > 0 && addrEnd > addrStart, `${arch}: angle-addr bounds`);
    const addrSpec = val.slice(addrStart, addrEnd);
    assert.equal(dec.decode(addrSpec), "alice.smith+alerts@mx-1.example.com");

    const atOff = callRoutine(arch, "catalog/email/at_split_off@0.0.0", "at_split_off", [addrSpec], [
      { kind: "buf", index: 0 },
      { kind: "int", value: addrSpec.length },
    ]);
    assert.equal(atOff, 18, `${arch}: at_split_off`);

    const local = addrSpec.slice(0, atOff);
    const dom = addrSpec.slice(atOff + 1);
    assert.equal(
      callRoutine(arch, "catalog/email/local_part_valid@0.0.0", "local_part_valid", [local], [
        { kind: "buf", index: 0 },
        { kind: "int", value: local.length },
      ]),
      1,
      `${arch}: local_part_valid`,
    );
    assert.equal(
      callRoutine(arch, "catalog/email/plus_tag_off@0.0.0", "plus_tag_off", [local], [
        { kind: "buf", index: 0 },
        { kind: "int", value: local.length },
      ]),
      11,
      `${arch}: plus_tag_off`,
    );
    assert.equal(
      callRoutine(arch, "catalog/email/domain_valid@0.0.0", "domain_valid", [dom], [
        { kind: "buf", index: 0 },
        { kind: "int", value: dom.length },
      ]),
      1,
      `${arch}: domain_valid`,
    );
    assert.equal(callRoutine(arch, "catalog/email/is_atext@0.0.0", "is_atext", [], [{ kind: "int", value: 43 }]), 1);
    assert.equal(callRoutine(arch, "catalog/email/is_atext@0.0.0", "is_atext", [], [{ kind: "int", value: 64 }]), 0);

    assert.equal(
      callRoutine(arch, "catalog/email/smtp_reply_code@0.0.0", "smtp_reply_code", [smtpCont], [
        { kind: "buf", index: 0 },
        { kind: "int", value: smtpCont.length },
      ]),
      250,
      `${arch}: smtp_reply_code cont`,
    );
    assert.equal(
      callRoutine(arch, "catalog/email/smtp_is_multiline@0.0.0", "smtp_is_multiline", [smtpCont], [
        { kind: "buf", index: 0 },
        { kind: "int", value: smtpCont.length },
      ]),
      1,
      `${arch}: smtp_is_multiline cont`,
    );
    assert.equal(
      callRoutine(arch, "catalog/email/smtp_is_multiline@0.0.0", "smtp_is_multiline", [smtpFinal], [
        { kind: "buf", index: 0 },
        { kind: "int", value: smtpFinal.length },
      ]),
      0,
      `${arch}: smtp_is_multiline final`,
    );
  }
});
