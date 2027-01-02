/**
 * Toolchain-free unit + CLI tests for PE32+/COFF (`win32-aarch64` `0xAA64` and `win32-x86_64`
 * `0x8664`) verify, inspect (`symbols`, `syscalls-inventory`), disassemble, and patch tools.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
  IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
  IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
  IMAGE_FILE_MACHINE_AMD64,
  IMAGE_FILE_MACHINE_ARM64,
  checkAndApplyPeSymbolPatch,
  checkPeSymbolRelocationFree,
  parseForeignPe,
  resolvePeSymbol,
} from "../src/foreign/pe-symbols.ts";
import {
  buildForeignPeSyscallInventory,
  verifyForeignPeContainer,
} from "../src/foreign/pe-syscall-inventory.ts";
import {
  WIN32_API_CATALOG,
  isPermanentlyForbiddenWin32Api,
  lookupWin32Api,
} from "../src/verify/win32-apis.ts";
import { patchPinnedPeAppImage } from "../src/xplat/app-image.ts";
import { packAppPayloadV1 } from "../src/xplat/app-payload.ts";
import {
  WIN32_ARM64_BCRYPT_IMPORTS,
  WIN32_ARM64_KERNEL32_IMPORTS,
  WIN32_ARM64_WS2_32_IMPORTS,
} from "../src/xplat/win32-arm64-shim.ts";
import {
  WIN32_X64_BCRYPT_IMPORTS,
  WIN32_X64_KERNEL32_IMPORTS,
  WIN32_X64_WS2_32_IMPORTS,
} from "../src/xplat/win32-x64-shim.ts";
import { runCli } from "./harness.ts";

type FixtureFn = { readonly name: string; readonly bytes: readonly number[] };

function writeAscii(buf: Uint8Array, off: number, s: string): void {
  for (let i = 0; i < s.length; i++) buf[off + i] = s.charCodeAt(i);
}

/**
 * Builds a minimal deterministic PE32+ executable/DLL with `.text`, `.rdata` (Export + Import
 * directories), `.pdata` (x64 12-byte or ARM64 8-byte packed unwind entries), and optional W^X.
 */
function buildSyntheticPeImage(opts: {
  readonly machine: number;
  readonly functions: readonly FixtureFn[];
  readonly imports?: readonly { readonly dll: string; readonly names: readonly string[] }[];
  readonly delayImports?: readonly { readonly dll: string; readonly names: readonly string[] }[];
  readonly corruptDelayDirRva?: number;
  readonly wxText?: boolean;
  readonly dllCharacteristics?: number;
  readonly isDll?: boolean;
}): Uint8Array {
  // Layout:
  //   0x0000: DOS header + PE\0\0 + COFF + PE32+ Opt (240 B) + 3 section headers
  //   0x0400: .text (RVA 0x1000)
  //   0x1400: .rdata (RVA 0x2000) -> Exports @ +0x000, Imports @ +0x400
  //   0x2400: .pdata (RVA 0x3000)
  const textOff = 0x0400;
  const textRva = 0x1000;
  const rdataOff = 0x1400;
  const rdataRva = 0x2000;
  const pdataOff = 0x2400;
  const pdataRva = 0x3000;
  const totalSize = 0x3000;

  const out = new Uint8Array(totalSize);
  const dv = new DataView(out.buffer);

  // DOS + PE header
  out[0] = 0x4d;
  out[1] = 0x5a;
  dv.setUint32(0x3c, 0x40, true);
  out[0x40] = 0x50;
  out[0x41] = 0x45;

  // COFF header (20 B @ 0x44)
  const coff = 0x44;
  dv.setUint16(coff + 0, opts.machine, true);
  dv.setUint16(coff + 2, 3, true); // 3 sections: .text, .rdata, .pdata
  dv.setUint16(coff + 16, 240, true); // SizeOfOptionalHeader
  dv.setUint16(coff + 18, opts.isDll ? 0x2022 : 0x0022, true);

  // Optional header (240 B @ 0x58)
  const opt = coff + 20;
  dv.setUint16(opt + 0, 0x20b, true); // PE32+
  dv.setUint32(opt + 16, textRva, true); // AddressOfEntryPoint
  dv.setBigUint64(opt + 24, 0x140000000n, true); // ImageBase
  dv.setUint16(
    opt + 70,
    opts.dllCharacteristics ??
      (IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE |
        IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA |
        IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
    true,
  );
  dv.setUint32(opt + 108, 16, true); // NumberOfRvaAndSizes

  // Write .text functions + .pdata
  let textPos = 0;
  const fnRvas: number[] = [];
  for (let i = 0; i < opts.functions.length; i++) {
    const fn = opts.functions[i]!;
    fnRvas.push(textRva + textPos);
    for (let k = 0; k < fn.bytes.length; k++) {
      out[textOff + textPos + k] = fn.bytes[k]!;
    }
    if (opts.machine === IMAGE_FILE_MACHINE_AMD64) {
      const p = pdataOff + i * 12;
      dv.setUint32(p, textRva + textPos, true);
      dv.setUint32(p + 4, textRva + textPos + fn.bytes.length, true);
      dv.setUint32(p + 8, 0, true);
    } else {
      // ARM64 8-byte packed unwind entry: flag = 1, FunctionLength = bytes/4 in bits [12:2]
      const p = pdataOff + i * 8;
      dv.setUint32(p, textRva + textPos, true);
      const wordLen = Math.floor(fn.bytes.length / 4) & 0x7ff;
      dv.setUint32(p + 4, 1 | (wordLen << 2), true);
    }
    textPos += fn.bytes.length;
  }
  const pdataSize = opts.functions.length * (opts.machine === IMAGE_FILE_MACHINE_AMD64 ? 12 : 8);

  // Export directory @ rdataOff + 0x000
  const expDirOff = rdataOff;
  const expDirRva = rdataRva;
  const nExp = opts.functions.length;
  const addrTblOff = expDirOff + 40;
  const namePtrOff = addrTblOff + nExp * 4;
  const ordTblOff = namePtrOff + nExp * 4;
  let strCursor = ordTblOff + nExp * 2;
  dv.setUint32(expDirOff + 20, nExp, true);
  dv.setUint32(expDirOff + 24, nExp, true);
  dv.setUint32(expDirOff + 28, rdataRva + (addrTblOff - rdataOff), true);
  dv.setUint32(expDirOff + 32, rdataRva + (namePtrOff - rdataOff), true);
  dv.setUint32(expDirOff + 36, rdataRva + (ordTblOff - rdataOff), true);
  for (let i = 0; i < nExp; i++) {
    dv.setUint32(addrTblOff + i * 4, fnRvas[i]!, true);
    dv.setUint32(namePtrOff + i * 4, rdataRva + (strCursor - rdataOff), true);
    dv.setUint16(ordTblOff + i * 2, i, true);
    writeAscii(out, strCursor, opts.functions[i]!.name);
    strCursor += opts.functions[i]!.name.length + 1;
  }

  // Import directory @ rdataOff + 0x400
  const impSpecs = opts.imports ?? [];
  const impDirOff = rdataOff + 0x400;
  const impDirRva = rdataRva + 0x400;
  let impDataCursor = impDirOff + (impSpecs.length + 1) * 20;
  if (impSpecs.length > 0) {
    for (let d = 0; d < impSpecs.length; d++) {
      const spec = impSpecs[d]!;
      const desc = impDirOff + d * 20;
      const dllNameOff = impDataCursor;
      writeAscii(out, dllNameOff, spec.dll);
      impDataCursor = (impDataCursor + spec.dll.length + 1 + 7) & ~7;

      const iatOff = impDataCursor;
      const iatRva = rdataRva + (iatOff - rdataOff);
      impDataCursor += (spec.names.length + 1) * 8;

      for (let k = 0; k < spec.names.length; k++) {
        const hnOff = impDataCursor;
        const hnRva = rdataRva + (hnOff - rdataOff);
        dv.setUint16(hnOff, 0, true);
        writeAscii(out, hnOff + 2, spec.names[k]!);
        impDataCursor = (impDataCursor + 2 + spec.names[k]!.length + 1 + 1) & ~1;
        dv.setUint32(iatOff + k * 8, hnRva, true);
      }

      dv.setUint32(desc + 0, iatRva, true); // ILT
      dv.setUint32(desc + 12, rdataRva + (dllNameOff - rdataOff), true); // Name
      dv.setUint32(desc + 16, iatRva, true); // IAT
    }
  }

  // Delay-Load Import directory @ rdataOff + 0x800 (DataDirectory[13], 32-byte ImgDelayDescr entries)
  const delaySpecs = opts.delayImports ?? [];
  const delayDirOff = rdataOff + 0x800;
  const delayDirRva = rdataRva + 0x800;
  let delayDataCursor = delayDirOff + (delaySpecs.length + 1) * 32;
  if (delaySpecs.length > 0) {
    for (let d = 0; d < delaySpecs.length; d++) {
      const spec = delaySpecs[d]!;
      const desc = delayDirOff + d * 32;
      const dllNameOff = delayDataCursor;
      writeAscii(out, dllNameOff, spec.dll);
      delayDataCursor = (delayDataCursor + spec.dll.length + 1 + 7) & ~7;

      const intOff = delayDataCursor;
      const intRva = rdataRva + (intOff - rdataOff);
      delayDataCursor += (spec.names.length + 1) * 8;

      for (let k = 0; k < spec.names.length; k++) {
        const name = spec.names[k]!;
        if (name.startsWith("#")) {
          const ord = Number(name.slice(1)) & 0xffff;
          dv.setUint32(intOff + k * 8, ord, true);
          dv.setUint32(intOff + k * 8 + 4, 0x80000000, true);
        } else {
          const hnOff = delayDataCursor;
          const hnRva = rdataRva + (hnOff - rdataOff);
          dv.setUint16(hnOff, 0, true);
          writeAscii(out, hnOff + 2, name);
          delayDataCursor = (delayDataCursor + 2 + name.length + 1 + 1) & ~1;
          dv.setUint32(intOff + k * 8, hnRva, true);
        }
      }

      dv.setUint32(desc + 0, 1, true); // grAttrs = dlattrRva (1)
      dv.setUint32(desc + 4, rdataRva + (dllNameOff - rdataOff), true); // rvaDLLName
      dv.setUint32(desc + 12, intRva, true); // rvaIAT
      dv.setUint32(desc + 16, intRva, true); // rvaINT
    }
  }

  // Data directories
  const dd = opt + 112;
  dv.setUint32(dd + 0, expDirRva, true);
  dv.setUint32(dd + 4, 0x380, true);
  if (impSpecs.length > 0) {
    dv.setUint32(dd + 8, impDirRva, true);
    dv.setUint32(dd + 12, (impSpecs.length + 1) * 20, true);
  }
  dv.setUint32(dd + 24, pdataRva, true);
  dv.setUint32(dd + 28, pdataSize, true);
  if (opts.corruptDelayDirRva !== undefined) {
    dv.setUint32(dd + 13 * 8, opts.corruptDelayDirRva, true);
    dv.setUint32(dd + 13 * 8 + 4, 64, true);
  } else if (delaySpecs.length > 0) {
    dv.setUint32(dd + 13 * 8, delayDirRva, true);
    dv.setUint32(dd + 13 * 8 + 4, (delaySpecs.length + 1) * 32, true);
  }

  // Section table (3 * 40 B @ opt + 240)
  const secTbl = opt + 240;
  const writeSec = (idx: number, name: string, vsz: number, rva: number, rsz: number, rptr: number, ch: number): void => {
    const o = secTbl + idx * 40;
    writeAscii(out, o, name);
    dv.setUint32(o + 8, vsz, true);
    dv.setUint32(o + 12, rva, true);
    dv.setUint32(o + 16, rsz, true);
    dv.setUint32(o + 20, rptr, true);
    dv.setUint32(o + 36, ch, true);
  };
  writeSec(0, ".text", Math.max(textPos, 16), textRva, 0x1000, textOff, opts.wxText ? 0xe0000020 : 0x60000020);
  writeSec(1, ".rdata", 0x1000, rdataRva, 0x1000, rdataOff, 0x40000040);
  writeSec(2, ".pdata", Math.max(pdataSize, 16), pdataRva, 0x0c00, pdataOff, 0x40000040);

  return out;
}

/** Builds a minimal raw COFF `.obj` (no MZ header) for ARM64 or AMD64. */
function buildSyntheticCoffObj(machine: number, fnName: string, code: readonly number[]): Uint8Array {
  const secOff = 0x80;
  const symOff = 0x100;
  const out = new Uint8Array(0x200);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, machine, true);
  dv.setUint16(2, 1, true); // 1 section
  dv.setUint32(8, symOff, true);
  dv.setUint32(12, 1, true); // 1 symbol
  dv.setUint16(16, 0, true); // SizeOfOptionalHeader = 0
  // Section .text @ 20
  writeAscii(out, 20, ".text");
  dv.setUint32(20 + 16, code.length, true);
  dv.setUint32(20 + 20, secOff, true);
  dv.setUint32(20 + 36, 0x60000020, true);
  for (let i = 0; i < code.length; i++) out[secOff + i] = code[i]!;
  // COFF symbol (short name <= 8 bytes)
  writeAscii(out, symOff, fnName);
  dv.setUint32(symOff + 8, 0, true); // value = 0
  dv.setUint16(symOff + 12, 1, true); // section 1
  out[symOff + 16] = 2; // EXTERNAL
  out[symOff + 17] = 0; // 0 aux
  return out;
}

test("PE32+ ARM64 (0xAA64): symbols, disassemble, verify-leaf, syscalls-inventory, verify-pe, and pe-patch-check", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pe-arm64-"));
  try {
    // ARM64 leaf: `add w0, w0, w1; ret` (8 bytes) + extra `nop; nop` slot capacity (16 bytes total)
    const addArm64 = [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5];
    const peArm64 = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_ARM64,
      functions: [{ name: "add_arm64", bytes: addArm64 }],
      imports: [{ dll: "KERNEL32.dll", names: ["ExitProcess", "WriteFile"] }],
    });
    const pePath = join(dir, "sample_arm64.exe");
    writeFileSync(pePath, peArm64);

    // 1. symbols --pe
    const symRes = runCli(["symbols", "--pe", pePath]);
    assert.equal(symRes.status, 0, symRes.stderr + symRes.stdout);
    const symJson = JSON.parse(symRes.stdout) as {
      ok: boolean;
      target: string;
      machine: string;
      pdata_count: number;
      imported_dlls: string[];
      symbols: { name: string; size: number }[];
    };
    assert.equal(symJson.ok, true);
    assert.equal(symJson.target, "win32-aarch64");
    assert.equal(symJson.machine, "0xaa64");
    assert.equal(symJson.pdata_count, 1);
    assert.deepEqual(symJson.imported_dlls, ["KERNEL32.dll"]);
    assert.equal(symJson.symbols[0]!.name, "add_arm64");
    assert.equal(symJson.symbols[0]!.size, 16);

    // 2. disassemble --pe --symbol
    const disRes = runCli(["disassemble", "--pe", pePath, "--symbol", "add_arm64"]);
    assert.equal(disRes.status, 0, disRes.stderr + disRes.stdout);
    const disJson = JSON.parse(disRes.stdout) as { ok: boolean; target: string; instructions: { mnemonic: string }[] };
    assert.equal(disJson.ok, true);
    assert.equal(disJson.target, "win32-aarch64");
    assert.equal(disJson.instructions[0]!.mnemonic, "add");

    // 3. verify-leaf --pe --symbol
    const verLeaf = runCli(["verify-leaf", "--pe", pePath, "--symbol", "add_arm64"]);
    assert.equal(verLeaf.status, 0, verLeaf.stderr + verLeaf.stdout);
    assert.equal((JSON.parse(verLeaf.stdout) as { ok: boolean }).ok, true);

    // 4. syscalls-inventory --pe
    const invRes = runCli(["syscalls-inventory", "--pe", pePath]);
    assert.equal(invRes.status, 0, invRes.stderr + invRes.stdout);
    const inv = JSON.parse(invRes.stdout) as {
      ok: boolean;
      verified: boolean;
      target: string;
      raw_syscall_count: number;
      conditional_apis: string[];
      forbidden_apis: string[];
    };
    assert.equal(inv.ok, true);
    assert.equal(inv.verified, false);
    assert.equal(inv.target, "win32-aarch64");
    assert.equal(inv.raw_syscall_count, 0);
    assert.deepEqual(inv.conditional_apis, ["ExitProcess", "WriteFile"]);
    assert.deepEqual(inv.forbidden_apis, []);

    // 5. verify-pe (passes with --require-hardening & --allow-apis, refuses narrower allowlist)
    const vpOk = runCli(["verify-pe", "--pe", pePath, "--require-hardening", "--allow-apis", "ExitProcess,WriteFile"]);
    assert.equal(vpOk.status, 0, vpOk.stderr + vpOk.stdout);
    const vpDeny = runCli(["verify-pe", "--pe", pePath, "--allow-apis", "ExitProcess"]);
    assert.equal(vpDeny.status, 1);

    // 6. pe-patch-check: requires explicit native --abi & --signature, patches add_arm64 with `ret`
    const outPath = join(dir, "patched_arm64.exe");
    const patchOk = runCli([
      "pe-patch-check",
      "--pe", pePath,
      "--symbol", "add_arm64",
      "--abi", "aapcs64",
      "--signature", "u64-to-u64",
      "--replacement-hex", "c0 03 5f d6",
      "--out", outPath,
    ]);
    assert.equal(patchOk.status, 0, patchOk.stderr + patchOk.stdout);
    const pj = JSON.parse(patchOk.stdout) as { ok: boolean; slack_bytes: number; outside_span_mutations: number };
    assert.equal(pj.ok, true);
    assert.equal(pj.slack_bytes, 12);
    assert.equal(pj.outside_span_mutations, 0);
    const patchedBuf = readFileSync(outPath);
    assert.equal(patchedBuf[0x0404], 0x00);
    assert.equal(patchedBuf[0x0407], 0xd4); // brk #0xf000

    // Negative: unaligned ARM64 patch & overflow refused
    assert.equal(runCli(["pe-patch-check", "--pe", pePath, "--symbol", "add_arm64", "--replacement-hex", "c0 03"]).status, 1);
    assert.equal(
      runCli([
        "pe-patch-check",
        "--pe", pePath,
        "--symbol", "add_arm64",
        "--replacement-hex", "1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 c0 03 5f d6",
      ]).status,
      1,
    );

    // Negative: raw ARM64 `svc #0` kernel bypass & forbidden Win32 API (`CreateProcessW`) & W^X & missing ASLR/NX refused!
    const rawSvcPe = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_ARM64,
      functions: [{ name: "bypass", bytes: [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6] }],
    });
    assert.equal(verifyForeignPeContainer(rawSvcPe).ok, false);

    const forbidApiPe = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_ARM64,
      functions: [{ name: "add_arm64", bytes: addArm64 }],
      imports: [{ dll: "KERNEL32.dll", names: ["CreateProcessW"] }],
    });
    const forbidRes = verifyForeignPeContainer(forbidApiPe);
    assert.equal(forbidRes.ok, false);
    assert.equal(forbidRes.code, "pe-policy-refused");

    const wxPe = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_ARM64,
      functions: [{ name: "add_arm64", bytes: addArm64 }],
      wxText: true,
    });
    assert.equal(verifyForeignPeContainer(wxPe).code, "pe-wx-violation");

    const noHardenPe = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_ARM64,
      functions: [{ name: "add_arm64", bytes: addArm64 }],
      dllCharacteristics: 0,
    });
    assert.equal(verifyForeignPeContainer(noHardenPe, { requireHardening: true }).code, "pe-missing-hardening");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("PE32+ x86-64 (0x8664) & raw COFF .obj (ARM64 + AMD64): fails closed on embedded 0f 05 with unproven ret and parses COFF symbols", () => {
  // Embedded `0f 05` inside `movabs rax, ...; ret` -> unproven `ret` can land inside the immediate,
  // so verify-pe MUST refuse fail-closed rather than exempting embedded trap bytes!
  const emb = [0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x00, 0x00, 0xc3];
  const peX64 = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [{ name: "emb_fn", bytes: emb }],
    imports: [{ dll: "KERNEL32.dll", names: ["ExitProcess"] }],
  });
  const inv = buildForeignPeSyscallInventory(peX64);
  assert.equal(inv.ok, true);
  assert.equal(inv.raw_syscall_count, 1);
  const verEmb = verifyForeignPeContainer(peX64, { allowedApis: ["ExitProcess"] });
  assert.equal(verEmb.ok, false);
  assert.equal(verEmb.code, "pe-policy-refused");

  // Clean x86-64 PE32+ without any kernel-trap byte patterns verifies cleanly!
  const cleanX64 = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [{ name: "clean_fn", bytes: [0x31, 0xc0, 0xc3] }],
    imports: [{ dll: "KERNEL32.dll", names: ["ExitProcess"] }],
  });
  assert.equal(verifyForeignPeContainer(cleanX64, { allowedApis: ["ExitProcess"] }).ok, true);

  // Raw ARM64 COFF .obj file
  const coffArm64 = buildSyntheticCoffObj(IMAGE_FILE_MACHINE_ARM64, "leaf_fn", [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6]);
  const parsedObj = parseForeignPe(coffArm64);
  assert.equal(parsedObj.ok, true);
  assert.equal(parsedObj.pe.kind, "COFF_OBJ");
  assert.equal(parsedObj.pe.target, "win32-aarch64");
  assert.equal(parsedObj.pe.symbols[0]!.name, "leaf_fn");
  const patchedObj = checkAndApplyPeSymbolPatch(coffArm64, parsedObj.pe, "leaf_fn", [0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(patchedObj.ok, true);
  assert.equal(patchedObj.slack_bytes, 4);
});

test("app-image patchPinnedPeAppImage validates COFF Machine for both AMD64 (0x8664) and ARM64 (0xAA64)", () => {
  const armPayload = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
    allowedSlotIndices: [0],
  });
  assert.equal(armPayload.ok, true);

  // Unknown COFF Machine 0x1234 -> refused fail-closed
  const badPe = new Uint8Array(128);
  const dv = new DataView(badPe.buffer);
  badPe[0] = 0x4d;
  badPe[1] = 0x5a;
  dv.setUint32(0x3c, 0x40, true);
  badPe[0x40] = 0x50;
  badPe[0x41] = 0x45;
  dv.setUint16(0x40 + 4, 0x1234, true);
  const badRes = patchPinnedPeAppImage(badPe, armPayload.payload);
  assert.equal(badRes.ok, false);
  assert.equal(badRes.code, "app-image-pe-unsupported-arch");
});

test("PE delay-load imports (DataDirectory[13]) and ordinal imports are inventoried and enforced fail-closed", () => {
  const addArm64 = [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6];

  // 1. Forbidden API hidden in delay-load directory must appear in inventory and be refused by verify-pe!
  const delayForbidden = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [{ name: "add_arm64", bytes: addArm64 }],
    imports: [{ dll: "KERNEL32.dll", names: ["ExitProcess"] }],
    delayImports: [{ dll: "KERNEL32.dll", names: ["CreateProcessW"] }],
  });
  const invForbid = buildForeignPeSyscallInventory(delayForbidden);
  assert.equal(invForbid.ok, true);
  assert.deepEqual(invForbid.forbidden_apis, ["CreateProcessW"]);
  assert.equal(invForbid.imports.some((i) => i.name === "CreateProcessW" && i.delay_load === true), true);
  const verForbid = verifyForeignPeContainer(delayForbidden);
  assert.equal(verForbid.ok, false);
  assert.equal(verForbid.code, "pe-policy-refused");

  // 2. Clean delay-load API is inventoried and subject to --allow-apis
  const delaySafe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [{ name: "add_arm64", bytes: addArm64 }],
    delayImports: [{ dll: "KERNEL32.dll", names: ["WriteFile"] }],
  });
  assert.equal(verifyForeignPeContainer(delaySafe, { allowedApis: ["WriteFile"] }).ok, true);
  assert.equal(verifyForeignPeContainer(delaySafe, { allowedApis: ["ExitProcess"] }).ok, false);

  // 3. Opaque ordinal import (#42) is refused fail-closed by verify-pe unless explicitly allowed
  const delayOrdinal = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [{ name: "add_arm64", bytes: addArm64 }],
    delayImports: [{ dll: "KERNEL32.dll", names: ["#42"] }],
  });
  assert.equal(verifyForeignPeContainer(delayOrdinal).ok, false);

  // 4. Unmapped delay-load directory fails closed at parse time
  const badDelay = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [{ name: "add_arm64", bytes: addArm64 }],
    corruptDelayDirRva: 0xdead0000,
  });
  const parsedBad = parseForeignPe(badDelay);
  assert.equal(parsedBad.ok, false);
  assert.equal(parsedBad.code, "pe-bad-delay-imports");

  // 5. Raw svc hidden in an uncovered .text gap after a clean exported function MUST be caught fail-closed!
  const hiddenGapPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [{ name: "add_arm64", bytes: addArm64 }],
  });
  // Extend .text VirtualSize to 32 bytes and place `svc #0` (01 00 00 d4) at offset 0x408 (outside add_arm64's 8 B span!)
  const gdv = new DataView(hiddenGapPe.buffer);
  const secTblOff = 0x44 + 20 + 240;
  gdv.setUint32(secTblOff + 8, 32, true); // .text VirtualSize = 32
  hiddenGapPe[0x0408] = 0x01;
  hiddenGapPe[0x0409] = 0x00;
  hiddenGapPe[0x040a] = 0x00;
  hiddenGapPe[0x040b] = 0xd4;
  const verGap = verifyForeignPeContainer(hiddenGapPe);
  assert.equal(verGap.ok, false);
  assert.equal(verGap.code, "pe-policy-refused");

  // 6. Split-symbol kernel traps (`0f | 05` on x64 and `01 00 | 00 d4` on ARM64) MUST be caught fail-closed!
  const splitX64 = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "first_half", bytes: [0x90, 0x0f] },
      { name: "second_half", bytes: [0x05, 0xc3] },
    ],
  });
  const verSplitX64 = verifyForeignPeContainer(splitX64);
  assert.equal(verSplitX64.ok, false);
  assert.equal(verSplitX64.code, "pe-policy-refused");

  const splitArm64 = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [
      { name: "arm_part1", bytes: [0x01, 0x00] },
      { name: "arm_part2", bytes: [0x00, 0xd4] },
    ],
  });
  // Clear .pdata so COFF/Export symbol bounds split right between byte +2 and byte +3
  const sdv = new DataView(splitArm64.buffer);
  sdv.setUint32(0x58 + 112 + 24, 0, true);
  sdv.setUint32(0x58 + 112 + 28, 0, true);
  const verSplitArm64 = verifyForeignPeContainer(splitArm64);
  assert.equal(verSplitArm64.ok, false);
  assert.equal(verSplitArm64.code, "pe-policy-refused");

  // 7. Stripped PE32+ with VirtualSize=8 < SizeOfRawData=4096 hiding `svc #0` in file-backed slack past VirtualSize!
  const slackPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_ARM64,
    functions: [],
  });
  const sldv = new DataView(slackPe.buffer);
  // Clear exports so image is stripped, set .text VirtualSize = 8 while SizeOfRawData = 0x1000
  sldv.setUint32(0x58 + 112 + 0, 0, true);
  sldv.setUint32(0x58 + 112 + 4, 0, true);
  sldv.setUint32(0x44 + 20 + 240 + 8, 8, true); // .text VirtualSize = 8
  for (let i = 0; i < addArm64.length; i++) slackPe[0x0400 + i] = addArm64[i]!;
  // Hide `svc #0` at +16 (past VirtualSize = 8, inside SizeOfRawData = 4096)
  slackPe[0x0410] = 0x01;
  slackPe[0x0411] = 0x00;
  slackPe[0x0412] = 0x00;
  slackPe[0x0413] = 0xd4;
  const verSlack = verifyForeignPeContainer(slackPe);
  assert.equal(verSlack.ok, false);
  assert.equal(verSlack.code, "pe-policy-refused");

  // 8. Security regression: overlapping .pdata unwind entries MUST be rejected fail-closed (`pe-overlapping-pdata`).
  const overlapPdata = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "fn_a", bytes: [0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x00, 0x00, 0xc3] },
      { name: "fn_b", bytes: [0x31, 0xc0, 0xc3] },
    ],
  });
  // Make fn_a's .pdata unwind end overlap fn_b's begin (begin=0x1000, end=0x100e overlaps fn_b @ 0x100b)
  const opdv = new DataView(overlapPdata.buffer);
  opdv.setUint32(0x2400 + 4, 0x100e, true);
  const parsedOverlapPdata = parseForeignPe(overlapPdata);
  assert.equal(parsedOverlapPdata.ok, false);
  assert.equal(parsedOverlapPdata.code, "pe-overlapping-pdata");

  // 9. Security regression: overlapping executable sections are merged into disjoint ranges so scan work stays O(image).
  const manySecPe = new Uint8Array(0x8000);
  const mdv = new DataView(manySecPe.buffer);
  manySecPe[0] = 0x4d; manySecPe[1] = 0x5a;
  mdv.setUint32(0x3c, 0x40, true);
  manySecPe[0x40] = 0x50; manySecPe[0x41] = 0x45;
  mdv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  const numOverlapSecs = 128;
  mdv.setUint16(0x46, numOverlapSecs, true);
  mdv.setUint16(0x44 + 16, 240, true);
  mdv.setUint16(0x58, 0x20b, true);
  mdv.setUint32(0x58 + 108, 16, true);
  const stbl = 0x58 + 240;
  for (let i = 0; i < numOverlapSecs; i++) {
    const o = stbl + i * 40;
    writeAscii(manySecPe, o, `.tx${String(i)}`);
    mdv.setUint32(o + 8, 0x4000, true);
    mdv.setUint32(o + 12, 0x10000 + i * 0x1000, true);
    mdv.setUint32(o + 16, 0x4000 - i * 16, true); // distinct endpoints overlapping same raw file bytes!
    mdv.setUint32(o + 20, 0x3000 + i * 16, true);
    mdv.setUint32(o + 36, 0x60000020, true);
  }
  // Place one raw `syscall` at offset 0x4000 inside the merged overlapping range
  manySecPe[0x4000] = 0x0f;
  manySecPe[0x4001] = 0x05;
  const invOverlap = buildForeignPeSyscallInventory(manySecPe);
  assert.equal(invOverlap.ok, true);
  assert.equal(invOverlap.raw_syscall_count, 1);
  assert.equal(verifyForeignPeContainer(manySecPe).ok, false);

  // 10. Security regression: two adjacent ARM64 COFF executable sections with DIFFERENT mod-4 phases
  //     (section 1 @ 0x100 phase 0 length 6; section 2 @ 0x106 phase 2 starting with `svc #0; ret`),
  //     zero symbols -> MUST preserve section 2's own 4-byte phase and refuse fail-closed!
  const phasedCoff = new Uint8Array(0x200);
  const pdv = new DataView(phasedCoff.buffer);
  pdv.setUint16(0, IMAGE_FILE_MACHINE_ARM64, true);
  pdv.setUint16(2, 2, true); // 2 executable sections, 0 symbols
  pdv.setUint16(16, 0, true); // SizeOfOptionalHeader = 0
  // Section 1 @ 20: .tx0 at file_offset 0x100 (phase 0), raw_size 6
  writeAscii(phasedCoff, 20, ".tx0");
  pdv.setUint32(20 + 16, 6, true);
  pdv.setUint32(20 + 20, 0x100, true);
  pdv.setUint32(20 + 36, 0x60000020, true);
  // Section 2 @ 60: .tx1 at file_offset 0x106 (phase 2), raw_size 8
  writeAscii(phasedCoff, 60, ".tx1");
  pdv.setUint32(60 + 16, 8, true);
  pdv.setUint32(60 + 20, 0x106, true);
  pdv.setUint32(60 + 36, 0x60000020, true);
  // Section 1 bytes: `add w0, w0, w1` + 2 padding bytes
  phasedCoff[0x100] = 0x00; phasedCoff[0x101] = 0x00; phasedCoff[0x102] = 0x01; phasedCoff[0x103] = 0x0b;
  phasedCoff[0x104] = 0x00; phasedCoff[0x105] = 0x00;
  // Section 2 bytes @ 0x106: `svc #0; ret` (`01 00 00 d4 c0 03 5f d6`)
  phasedCoff[0x106] = 0x01; phasedCoff[0x107] = 0x00; phasedCoff[0x108] = 0x00; phasedCoff[0x109] = 0xd4;
  phasedCoff[0x10a] = 0xc0; phasedCoff[0x10b] = 0x03; phasedCoff[0x10c] = 0x5f; phasedCoff[0x10d] = 0xd6;
  const invPhased = buildForeignPeSyscallInventory(phasedCoff);
  assert.equal(invPhased.ok, true);
  assert.equal(invPhased.raw_syscall_count, 1);
  assert.equal(invPhased.raw_syscalls[0]!.file_offset, 0x106);
  const verPhased = verifyForeignPeContainer(phasedCoff);
  assert.equal(verPhased.ok, false);
  assert.equal(verPhased.code, "pe-policy-refused");

  // 11. Two file-adjacent PE32+ executable sections with DIFFERENT RVA mappings MUST report each trap
  //     at its exact true section RVA / VA (never shifted onto the first section's RVA mapping!).
  const diffRvaPe = new Uint8Array(0x2000);
  const ddv = new DataView(diffRvaPe.buffer);
  diffRvaPe[0] = 0x4d; diffRvaPe[1] = 0x5a;
  ddv.setUint32(0x3c, 0x40, true);
  diffRvaPe[0x40] = 0x50; diffRvaPe[0x41] = 0x45;
  ddv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  ddv.setUint16(0x46, 2, true); // 2 executable sections
  ddv.setUint16(0x44 + 16, 240, true);
  ddv.setUint16(0x58, 0x20b, true);
  ddv.setBigUint64(0x58 + 24, 0x140000000n, true);
  ddv.setUint32(0x58 + 108, 16, true);
  const dstbl = 0x58 + 240;
  // Section 1: .tx0 file 0x400..0x800 -> RVA 0x1000
  writeAscii(diffRvaPe, dstbl, ".tx0");
  ddv.setUint32(dstbl + 8, 0x400, true);
  ddv.setUint32(dstbl + 12, 0x1000, true);
  ddv.setUint32(dstbl + 16, 0x400, true);
  ddv.setUint32(dstbl + 20, 0x400, true);
  ddv.setUint32(dstbl + 36, 0x60000020, true);
  // Section 2: .tx1 file 0x800..0xc00 -> RVA 0x9000 (file-adjacent, different RVA delta!)
  writeAscii(diffRvaPe, dstbl + 40, ".tx1");
  ddv.setUint32(dstbl + 40 + 8, 0x400, true);
  ddv.setUint32(dstbl + 40 + 12, 0x9000, true);
  ddv.setUint32(dstbl + 40 + 16, 0x400, true);
  ddv.setUint32(dstbl + 40 + 20, 0x800, true);
  ddv.setUint32(dstbl + 40 + 36, 0x60000020, true);
  // Place `syscall` at offset 0x800 (RVA 0x9000, VA 0x140009000)
  diffRvaPe[0x800] = 0x0f;
  diffRvaPe[0x801] = 0x05;
  const invDiffRva = buildForeignPeSyscallInventory(diffRvaPe);
  assert.equal(invDiffRva.ok, true);
  assert.equal(invDiffRva.raw_syscall_count, 1);
  assert.equal(invDiffRva.raw_syscalls[0]!.rva, "0x9000");
  assert.equal(invDiffRva.raw_syscalls[0]!.vaddr, "0x140009000");

  // 12. Security regression: x64 nested file ranges mapped at different RVAs with `syscall` (`0f | 05`)
  //     placed across the artificial trimmed cut MUST be caught fail-closed!
  const nestedCutPe = new Uint8Array(0x2000);
  const ndv = new DataView(nestedCutPe.buffer);
  nestedCutPe[0] = 0x4d; nestedCutPe[1] = 0x5a;
  ndv.setUint32(0x3c, 0x40, true);
  nestedCutPe[0x40] = 0x50; nestedCutPe[0x41] = 0x45;
  ndv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  ndv.setUint16(0x46, 2, true);
  ndv.setUint16(0x44 + 16, 240, true);
  ndv.setUint16(0x58, 0x20b, true);
  ndv.setBigUint64(0x58 + 24, 0x140000000n, true);
  ndv.setUint32(0x58 + 108, 16, true);
  const nstbl = 0x58 + 240;
  // .tx0: file 0x400..0x410 -> RVA 0x1000
  writeAscii(nestedCutPe, nstbl, ".tx0");
  ndv.setUint32(nstbl + 8, 0x10, true);
  ndv.setUint32(nstbl + 12, 0x1000, true);
  ndv.setUint32(nstbl + 16, 0x10, true);
  ndv.setUint32(nstbl + 20, 0x400, true);
  ndv.setUint32(nstbl + 36, 0x60000020, true);
  // .tx1: file 0x400..0x420 -> RVA 0x5000 (trimmed at artificial cut 0x410!)
  writeAscii(nestedCutPe, nstbl + 40, ".tx1");
  ndv.setUint32(nstbl + 40 + 8, 0x20, true);
  ndv.setUint32(nstbl + 40 + 12, 0x5000, true);
  ndv.setUint32(nstbl + 40 + 16, 0x20, true);
  ndv.setUint32(nstbl + 40 + 20, 0x400, true);
  ndv.setUint32(nstbl + 40 + 36, 0x60000020, true);
  // Place `0f` at 0x40f and `05` at 0x410 right across the artificial cut!
  for (let i = 0x400; i < 0x420; i++) nestedCutPe[i] = 0x90;
  nestedCutPe[0x40f] = 0x0f;
  nestedCutPe[0x410] = 0x05;
  const verNestedCut = verifyForeignPeContainer(nestedCutPe);
  assert.equal(verNestedCut.ok, false);
  assert.equal(verNestedCut.code, "pe-policy-refused");

  // 13. Security regression: ARM64 `svc #0` split across two adjacent differently-phased COFF subsections
  //     (`.tx0` @ 0x100..0x106 ending in `01 00`; `.tx1` @ 0x106..0x10a starting with `00 d4`) MUST be caught!
  const straddleArmCoff = new Uint8Array(0x200);
  const sadv = new DataView(straddleArmCoff.buffer);
  sadv.setUint16(0, IMAGE_FILE_MACHINE_ARM64, true);
  sadv.setUint16(2, 2, true);
  sadv.setUint16(16, 0, true);
  writeAscii(straddleArmCoff, 20, ".tx0");
  sadv.setUint32(20 + 16, 6, true);
  sadv.setUint32(20 + 20, 0x100, true);
  sadv.setUint32(20 + 36, 0x60000020, true);
  writeAscii(straddleArmCoff, 60, ".tx1");
  sadv.setUint32(60 + 16, 6, true);
  sadv.setUint32(60 + 20, 0x106, true);
  sadv.setUint32(60 + 36, 0x60000020, true);
  // 0x100..0x103: `nop` (1f 20 03 d5), 0x104..0x107: `svc #0` (`01 00 | 00 d4`) straddling 0x106!
  straddleArmCoff[0x100] = 0x1f; straddleArmCoff[0x101] = 0x20; straddleArmCoff[0x102] = 0x03; straddleArmCoff[0x103] = 0xd5;
  straddleArmCoff[0x104] = 0x01; straddleArmCoff[0x105] = 0x00;
  straddleArmCoff[0x106] = 0x00; straddleArmCoff[0x107] = 0xd4;
  straddleArmCoff[0x108] = 0xc0; straddleArmCoff[0x109] = 0x03; straddleArmCoff[0x10a] = 0x5f; straddleArmCoff[0x10b] = 0xd6;
  const verStraddleArm = verifyForeignPeContainer(straddleArmCoff);
  assert.equal(verStraddleArm.ok, false);
  assert.equal(verStraddleArm.code, "pe-policy-refused");

  // 14. Security regression (Finding #5): pe-patch-check on win32-x86_64 MUST reject missing ABI,
  //     MUST reject SysV ABI, MUST enforce Windows x64 ABI (rcx, rdx, r8, r9) refusing deref of
  //     integer rcx under `u64-to-u64`, and accept pure arithmetic on rcx!
  const x64Dir = mkdtempSync(join(tmpdir(), "zero-pe-win64-"));
  try {
    const x64PeBytes = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_AMD64,
      functions: [
        { name: "inc_rcx", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3, 0x90, 0x90, 0x90] },
      ],
    });
    const x64PePath = join(x64Dir, "win64.dll");
    writeFileSync(x64PePath, x64PeBytes);
    // Rejects missing --abi/--signature
    const noAbi = runCli([
      "pe-patch-check", "--pe", x64PePath, "--symbol", "inc_rcx", "--replacement-hex", "48 8b 01 c3",
    ]);
    assert.equal(noAbi.status, 1);
    assert.equal(JSON.parse(noAbi.stdout).code, "pe-patch-abi-required");
    // Rejects wrong ABI (`sysv` on Windows x64)
    const wrongAbi = runCli([
      "pe-patch-check", "--pe", x64PePath, "--symbol", "inc_rcx",
      "--abi", "sysv", "--signature", "u64-to-u64", "--replacement-hex", "48 8d 41 01 c3",
    ]);
    assert.equal(wrongAbi.status, 1);
    assert.equal(JSON.parse(wrongAbi.stdout).code, "pe-patch-abi-invalid");
    // Under `--abi win64 --signature u64-to-u64`, dereferencing rcx (`mov rax, [rcx]; ret`) MUST be refused!
    const derefRcx = runCli([
      "pe-patch-check", "--pe", x64PePath, "--symbol", "inc_rcx",
      "--abi", "win64", "--signature", "u64-to-u64", "--replacement-hex", "48 8b 01 c3",
    ]);
    assert.equal(derefRcx.status, 1);
    assert.equal(JSON.parse(derefRcx.stdout).ok, false);
    // Pure integer arithmetic on Windows x64 arg1 `rcx` (`lea rax, [rcx + 2]; ret`) passes!
    const okWin64 = runCli([
      "pe-patch-check", "--pe", x64PePath, "--symbol", "inc_rcx",
      "--abi", "win64", "--signature", "u64-to-u64", "--replacement-hex", "48 8d 41 02 c3",
    ]);
    assert.equal(okWin64.status, 0, okWin64.stderr);
    assert.equal(JSON.parse(okWin64.stdout).ok, true);
  } finally {
    rmSync(x64Dir, { recursive: true, force: true });
  }

  // 15. Security regression (Finding #6): x64 PE32+ where AddressOfEntryPoint OR a direct `jmp` lands
  //     inside `mov eax, 0x050f9090` directly on embedded `0f 05` bytes MUST NOT be exempted and MUST fail closed!
  const midEntryPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "tricky", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }, // 0f 05 at offset +3 (RVA 0x1003)
    ],
  });
  // Point OptionalHeader.AddressOfEntryPoint (0x58 + 16) straight to RVA 0x1003 (mid-instruction `0f 05`!)
  new DataView(midEntryPe.buffer).setUint32(0x58 + 16, 0x1003, true);
  const verMidEntry = verifyForeignPeContainer(midEntryPe);
  assert.equal(verMidEntry.ok, false);
  assert.equal(verMidEntry.code, "pe-policy-refused");

  // Also test direct `jmp` targeting mid-instruction `0f 05` (+3 inside `tricky`)!
  const midJmpPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "caller", bytes: [0xeb, 0x04, 0xc3] }, // RVA 0x1000: jmp +4 -> RVA 0x1006 (0f 05 inside tricky!)
      { name: "tricky", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }, // RVA 0x1003: +3 = RVA 0x1006!
    ],
  });
  const verMidJmp = verifyForeignPeContainer(midJmpPe);
  assert.equal(verMidJmp.ok, false);
  assert.equal(verMidJmp.code, "pe-policy-refused");

  // 16. Security regression (Finding #2): win64 ABI preserves nonvolatile XMM6..XMM15 -> under a SIMD-capable
  //     profile (`zerolang-simd-v1`), clobbering xmm6 (`pxor xmm6, xmm6; xor eax, eax; ret`) MUST be refused
  //     fail-closed (`abi-violation`), while writing volatile xmm0 (`pxor xmm0, xmm0`) passes cleanly!
  const badXmm6 = runCli([
    "verify-leaf", "--profile", "zerolang-simd-v1",
    "--abi", "win64", "--signature", "u64-to-u64",
    "--hex", "66 0f ef f6 31 c0 c3",
  ]);
  assert.equal(badXmm6.status, 1);
  const badXmm6Obj = JSON.parse(badXmm6.stdout) as { ok: boolean; code: string };
  assert.equal(badXmm6Obj.ok, false);
  assert.equal(badXmm6Obj.code, "abi-violation");
  const okXmm0 = runCli([
    "verify-leaf", "--profile", "zerolang-simd-v1",
    "--abi", "win64", "--signature", "u64-to-u64",
    "--hex", "66 0f ef c0 31 c0 c3",
  ]);
  assert.equal(okXmm0.status, 0, okXmm0.stderr + okXmm0.stdout);
  assert.equal(JSON.parse(okXmm0.stdout).ok, true);

  // 17. Security regression (Finding #3): COFF .obj with 2,000 aliased symbols pointing to one large
  //     (64 KiB) span MUST deduplicate spans and complete quickly without GiBs of copy/scan amplification!
  const aliasCount = 2000;
  const textSz = 65536;
  const aliasSymOff = 60 + textSz;
  const aliasBuf = new Uint8Array(aliasSymOff + aliasCount * 18 + 4);
  const adv = new DataView(aliasBuf.buffer);
  adv.setUint16(0, IMAGE_FILE_MACHINE_AMD64, true);
  adv.setUint16(2, 1, true); // 1 section
  adv.setUint32(8, aliasSymOff, true); // PointerToSymbolTable
  adv.setUint32(12, aliasCount, true); // NumberOfSymbols
  adv.setUint16(16, 0, true);
  writeAscii(aliasBuf, 20, ".text");
  adv.setUint32(20 + 16, textSz, true);
  adv.setUint32(20 + 20, 60, true);
  adv.setUint32(20 + 36, 0x60000020, true);
  for (let i = 0; i < textSz - 1; i++) aliasBuf[60 + i] = 0x90;
  aliasBuf[60 + textSz - 1] = 0xc3;
  for (let i = 0; i < aliasCount; i++) {
    const so = aliasSymOff + i * 18;
    writeAscii(aliasBuf, so, `a${String(i).padStart(6, "0")}`);
    adv.setUint32(so + 8, 0, true); // value = 0 (all alias offset 0!)
    adv.setInt16(so + 12, 1, true); // section 1
    adv.setUint16(so + 14, 0x20, true); // function
    aliasBuf[so + 16] = 2; // EXTERNAL
  }
  adv.setUint32(aliasSymOff + aliasCount * 18, 4, true);
  const t0 = Date.now();
  const invAlias = buildForeignPeSyscallInventory(aliasBuf);
  const aliasMs = Date.now() - t0;
  assert.equal(invAlias.ok, true);
  assert.equal(aliasMs < 5000, true, `COFF alias scan took too long: ${String(aliasMs)}ms`);

  // 18. Security regression (Finding #4): resolvePeSymbol MUST reject attacker-sized (>1 MiB) NOP symbol
  //     fail-closed (`pe-symbol-too-large`) without decoding megabytes of NOPs!
  const bigSymSz = 1024 * 1024 + 4096;
  const bigSymOff = 60 + bigSymSz;
  const bigCoff = new Uint8Array(bigSymOff + 18 + 4);
  const bdv = new DataView(bigCoff.buffer);
  bdv.setUint16(0, IMAGE_FILE_MACHINE_AMD64, true);
  bdv.setUint16(2, 1, true);
  bdv.setUint32(8, bigSymOff, true);
  bdv.setUint32(12, 1, true);
  writeAscii(bigCoff, 20, ".text");
  bdv.setUint32(20 + 16, bigSymSz, true);
  bdv.setUint32(20 + 20, 60, true);
  bdv.setUint32(20 + 36, 0x60000020, true);
  bigCoff.fill(0x90, 60, 60 + bigSymSz - 1);
  bigCoff[60 + bigSymSz - 1] = 0xc3;
  writeAscii(bigCoff, bigSymOff, "huge_nop");
  bdv.setUint32(bigSymOff + 8, 0, true);
  bdv.setInt16(bigSymOff + 12, 1, true);
  bdv.setUint16(bigSymOff + 14, 0x20, true);
  bigCoff[bigSymOff + 16] = 2;
  bdv.setUint32(bigSymOff + 18, 4, true);
  const parsedBig = parseForeignPe(bigCoff);
  assert.equal(parsedBig.ok, true);
  const tBig = Date.now();
  const resBig = resolvePeSymbol(bigCoff, parsedBig.pe, "huge_nop");
  const bigMs = Date.now() - tBig;
  assert.equal(resBig.ok, false);
  assert.equal(resBig.code, "pe-symbol-too-large");
  assert.equal(bigMs < 500, true, `resolvePeSymbol took too long: ${String(bigMs)}ms`);

  // 19. Regression: x64 tail-call thunk ending in 0x00/0x90/0xcc operand bytes (`jmp rel32` = `e9 00 00 00 00`)
  //     MUST NOT have its displacement bytes stripped as padding!
  const thunkPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [{ name: "tail_thunk", bytes: [0xe9, 0x00, 0x00, 0x00, 0x00] }],
  });
  const parsedThunk = parseForeignPe(thunkPe);
  assert.equal(parsedThunk.ok, true);
  const resolvedThunk = resolvePeSymbol(thunkPe, parsedThunk.pe, "tail_thunk");
  assert.equal(resolvedThunk.ok, true);
  assert.deepEqual(resolvedThunk.bytes, [0xe9, 0x00, 0x00, 0x00, 0x00]);

  // 20. Security regression: same file bytes mapped at TWO distinct RVAs (.tx0 @ RVA 0x1000, .tx1 @ RVA 0x2000)
  //     where the SECOND mapping's relative `jmp` lands on embedded `0f 05` inside `.tx2` (@ RVA 0x3003)
  //     MUST NOT be deduplicated away and MUST cause verify-pe to refuse fail-closed!
  const dualRvaPe = new Uint8Array(0x2000);
  const drdv = new DataView(dualRvaPe.buffer);
  dualRvaPe[0] = 0x4d; dualRvaPe[1] = 0x5a;
  drdv.setUint32(0x3c, 0x40, true);
  dualRvaPe[0x40] = 0x50; dualRvaPe[0x41] = 0x45;
  drdv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  drdv.setUint16(0x46, 3, true); // 3 executable sections
  drdv.setUint16(0x44 + 16, 240, true);
  drdv.setUint16(0x58, 0x20b, true);
  drdv.setBigUint64(0x58 + 24, 0x140000000n, true);
  drdv.setUint32(0x58 + 108, 16, true);
  // Point DataDirectory[3] (.pdata) to 0x800 (12 bytes) defining `tricky` at RVA 0x3000..0x3006
  drdv.setUint32(0x58 + 112 + 3 * 8, 0x3200, true);
  drdv.setUint32(0x58 + 112 + 3 * 8 + 4, 12, true);
  const drstbl = 0x58 + 240;
  // .tx0: file 0x400..0x405 -> RVA 0x1000
  writeAscii(dualRvaPe, drstbl, ".tx0");
  drdv.setUint32(drstbl + 8, 5, true);
  drdv.setUint32(drstbl + 12, 0x1000, true);
  drdv.setUint32(drstbl + 16, 5, true);
  drdv.setUint32(drstbl + 20, 0x400, true);
  drdv.setUint32(drstbl + 36, 0x60000020, true);
  // .tx1: SAME file bytes 0x400..0x405 -> RVA 0x2000!
  writeAscii(dualRvaPe, drstbl + 40, ".tx1");
  drdv.setUint32(drstbl + 40 + 8, 5, true);
  drdv.setUint32(drstbl + 40 + 12, 0x2000, true);
  drdv.setUint32(drstbl + 40 + 16, 5, true);
  drdv.setUint32(drstbl + 40 + 20, 0x400, true);
  drdv.setUint32(drstbl + 40 + 36, 0x60000020, true);
  // .tx2: file 0x600..0x820 -> RVA 0x3000 (`tricky` @ 0x3000..0x3006 + .pdata @ 0x3200)
  writeAscii(dualRvaPe, drstbl + 80, ".tx2");
  drdv.setUint32(drstbl + 80 + 8, 0x220, true);
  drdv.setUint32(drstbl + 80 + 12, 0x3000, true);
  drdv.setUint32(drstbl + 80 + 16, 0x220, true);
  drdv.setUint32(drstbl + 80 + 20, 0x600, true);
  drdv.setUint32(drstbl + 80 + 36, 0x60000020, true);
  // Bytes at 0x400: `jmp +0x0ffe` (`e9 fe 0f 00 00`):
  //   from .tx0 (0x1000) -> 0x1005 + 0x0ffe = 0x2003 (harmless)
  //   from .tx1 (0x2000) -> 0x2005 + 0x0ffe = 0x3003 (lands right on embedded `0f 05` inside `tricky`!)
  dualRvaPe[0x400] = 0xe9; dualRvaPe[0x401] = 0xfe; dualRvaPe[0x402] = 0x0f; dualRvaPe[0x403] = 0x00; dualRvaPe[0x404] = 0x00;
  // Bytes at 0x600 (RVA 0x3000): `mov eax, 0x050f9090; ret` (`b8 90 90 0f 05 c3`) -> `0f 05` at RVA 0x3003!
  const trickyBytes = [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3];
  for (let i = 0; i < trickyBytes.length; i++) dualRvaPe[0x600 + i] = trickyBytes[i]!;
  // .pdata @ 0x800 (RVA 0x3200): begin=0x3000, end=0x3006
  drdv.setUint32(0x800, 0x3000, true);
  drdv.setUint32(0x804, 0x3006, true);
  const verDualRva = verifyForeignPeContainer(dualRvaPe);
  assert.equal(verDualRva.ok, false);
  assert.equal(verDualRva.code, "pe-policy-refused");

  // 21. Security regression: non-IAT indirect CALL (`call rax` = `ff d0`) MUST invalidate embedded-byte
  //     exemptions just like an indirect jump, so embedded `0f 05` inside `mov eax, 0x050f9090` is refused!
  const indCallPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "ind_caller", bytes: [0xff, 0xd0, 0xc3] }, // call rax; ret
      { name: "emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
    ],
  });
  const verIndCall = verifyForeignPeContainer(indCallPe);
  assert.equal(verIndCall.ok, false);
  assert.equal(verIndCall.code, "pe-policy-refused");

  // 22. Security regression: `.tx0` (@ RVA 0x1000, file 0x400..0x405) HAS a `.pdata` symbol covering its
  //     file bytes, while `.tx1` (@ RVA 0x2000, SAME file 0x400..0x405) has NO symbol of its own -> coverage
  //     must be keyed by `(mapping/RVA, offset)` so `.tx1` is STILL gap-scanned and its branch into `.tx2`'s
  //     embedded `0f 05` (@ RVA 0x3003) causes verify-pe to refuse fail-closed!
  const symAliasPe = new Uint8Array(dualRvaPe);
  const sadv2 = new DataView(symAliasPe.buffer);
  // Expand .pdata at 0x800 (RVA 0x3200) to 2 entries (24 bytes):
  //   entry 0: .tx0 symbol at RVA 0x1000..0x1005 (covers file 0x400..0x405 ONLY at mapping 0x1000!)
  //   entry 1: .tx2 `tricky` at RVA 0x3000..0x3006
  sadv2.setUint32(0x58 + 112 + 3 * 8 + 4, 24, true);
  sadv2.setUint32(0x800, 0x1000, true);
  sadv2.setUint32(0x804, 0x1005, true);
  sadv2.setUint32(0x80c, 0x3000, true);
  sadv2.setUint32(0x810, 0x3006, true);
  const verSymAlias = verifyForeignPeContainer(symAliasPe);
  assert.equal(verSymAlias.ok, false);
  assert.equal(verSymAlias.code, "pe-policy-refused");

  // 23. Security regression (Finding #1): embedded `0f 05` inside `.tx0` symbol `tricky` (RVA 0x1000)
  //     whose file bytes are mapped executable a SECOND time at `.tx1` (RVA 0x2000) where AddressOfEntryPoint
  //     targets 0x2003 MUST NOT be exempted -> verify-pe refuses fail-closed!
  const multiMapEmb = new Uint8Array(0x2000);
  const mmdv = new DataView(multiMapEmb.buffer);
  multiMapEmb[0] = 0x4d; multiMapEmb[1] = 0x5a;
  mmdv.setUint32(0x3c, 0x40, true);
  multiMapEmb[0x40] = 0x50; multiMapEmb[0x41] = 0x45;
  mmdv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  mmdv.setUint16(0x46, 2, true);
  mmdv.setUint16(0x44 + 16, 240, true);
  mmdv.setUint16(0x58, 0x20b, true);
  mmdv.setUint32(0x58 + 16, 0x2003, true); // AddressOfEntryPoint = 0x2003 (in alias .tx1, right on `0f 05`!)
  mmdv.setBigUint64(0x58 + 24, 0x140000000n, true);
  mmdv.setUint32(0x58 + 108, 16, true);
  mmdv.setUint32(0x58 + 112 + 3 * 8, 0x1200, true); // .pdata @ RVA 0x1200 (file 0x600)
  mmdv.setUint32(0x58 + 112 + 3 * 8 + 4, 12, true);
  const mmstbl = 0x58 + 240;
  // .tx0: file 0x400..0x620 -> RVA 0x1000
  writeAscii(multiMapEmb, mmstbl, ".tx0");
  mmdv.setUint32(mmstbl + 8, 0x220, true);
  mmdv.setUint32(mmstbl + 12, 0x1000, true);
  mmdv.setUint32(mmstbl + 16, 0x220, true);
  mmdv.setUint32(mmstbl + 20, 0x400, true);
  mmdv.setUint32(mmstbl + 36, 0x60000020, true);
  // .tx1: SAME file 0x400..0x410 -> RVA 0x2000 (second executable mapping of the same file bytes!)
  writeAscii(multiMapEmb, mmstbl + 40, ".tx1");
  mmdv.setUint32(mmstbl + 40 + 8, 0x10, true);
  mmdv.setUint32(mmstbl + 40 + 12, 0x2000, true);
  mmdv.setUint32(mmstbl + 40 + 16, 0x10, true);
  mmdv.setUint32(mmstbl + 40 + 20, 0x400, true);
  mmdv.setUint32(mmstbl + 40 + 36, 0x60000020, true);
  // `mov eax, 0x050f9090; ret` at file 0x400 (0f 05 at offset +3!)
  const embTrap = [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3];
  for (let i = 0; i < embTrap.length; i++) multiMapEmb[0x400 + i] = embTrap[i]!;
  // .pdata @ file 0x600: symbol at RVA 0x1000..0x1006
  mmdv.setUint32(0x600, 0x1000, true);
  mmdv.setUint32(0x604, 0x1006, true);
  const verMultiMap = verifyForeignPeContainer(multiMapEmb);
  assert.equal(verMultiMap.ok, false);
  assert.equal(verMultiMap.code, "pe-policy-refused");

  // 24. Security regression (Finding #2): Win64 ABI has NO red zone (`redZoneBytes: 0`), so accessing
  //     below RSP (`mov [rsp - 8], rcx; mov rax, [rsp - 8]; ret`) MUST be rejected under `--abi win64`!
  const redZoneWin64 = runCli([
    "verify-leaf", "--abi", "win64", "--signature", "u64-to-u64",
    "--hex", "48 89 4c 24 f8 48 8b 44 24 f8 c3",
  ]);
  assert.equal(redZoneWin64.status, 1);
  assert.equal(JSON.parse(redZoneWin64.stdout).ok, false);
  assert.equal(JSON.parse(redZoneWin64.stdout).code, "illegal-memory-access");

  // 25. Security regression (Finding #3): checkAndApplyPeSymbolPatch MUST refuse patching a symbol whose
  //     byte span contains another independently callable export/entry (`pe-patch-overlapping-symbol`)!
  const overlapPatchPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "outer_fn", bytes: [0x90, 0x90, 0x90, 0x90, 0x48, 0x8d, 0x41, 0x01, 0xc3] },
      { name: "inner_fn", bytes: [0x31, 0xc0, 0xc3] },
    ],
  });
  // Patch export address table entry for `inner_fn` (second export) to point strictly INSIDE `outer_fn` (+4 = RVA 0x1004)
  const parsedOrigOv = parseForeignPe(overlapPatchPe);
  assert.equal(parsedOrigOv.ok, true);
  // Point `.pdata` entry 0 (`outer_fn`) end past `inner_fn`? No, .pdata rejects overlaps; instead move
  // `inner_fn`'s Export Address Table RVA inside `outer_fn` (0x1004) while keeping `.pdata` non-overlapping!
  const ovDv = new DataView(overlapPatchPe.buffer);
  // In buildSyntheticPeImage, .pdata is 1 entry per fn; make `outer_fn` span 0x1000..0x1009 and move
  // `inner_fn`'s export RVA (Export EAT[1] at rdataOff + 0x40 + 4) to 0x1004 (strictly inside outer_fn!)
  const expDirRva = ovDv.getUint32(0x58 + 112, true);
  const rdataSec = parsedOrigOv.pe.sections.find((s) => s.name === ".rdata")!;
  const expOff = rdataSec.raw_ptr + (expDirRva - rdataSec.virtual_address);
  const eatRva = ovDv.getUint32(expOff + 28, true);
  const eatOff = rdataSec.raw_ptr + (eatRva - rdataSec.virtual_address);
  // Move second export (`inner_fn`) RVA to 0x1004 (strictly inside `outer_fn` 0x1000..0x1009!)
  ovDv.setUint32(eatOff + 4, 0x1004, true);
  // Clear second .pdata entry so .pdata itself doesn't overlap
  const pdataDirRva = ovDv.getUint32(0x58 + 112 + 3 * 8, true);
  const pdataSec = parsedOrigOv.pe.sections.find((s) => s.name === ".pdata")!;
  const pdataFileOff = pdataSec.raw_ptr + (pdataDirRva - pdataSec.virtual_address);
  ovDv.setUint32(0x58 + 112 + 3 * 8 + 4, 12, true); // only 1 .pdata entry (outer_fn: 0x1000..0x1009)
  assert.equal(pdataFileOff > 0, true);
  const parsedOv = parseForeignPe(overlapPatchPe);
  assert.equal(parsedOv.ok, true);
  const ovPatchRes = checkAndApplyPeSymbolPatch(overlapPatchPe, parsedOv.pe, "outer_fn", [0x31, 0xc0, 0xc3]);
  assert.equal(ovPatchRes.ok, false);
  assert.equal(ovPatchRes.code, "pe-patch-overlapping-symbol");

  // 26. Security regression: ordinal-only Export Address Table (EAT) entry (not in NumberOfNames!)
  //     inside `outer_fn`'s span MUST be detected and refused (`pe-patch-overlapping-symbol`)!
  const ordEatPe = new Uint8Array(overlapPatchPe);
  const oedv = new DataView(ordEatPe.buffer);
  // Set NumberOfNames = 1 (only `outer_fn` is named), keeping NumberOfFunctions = 2 where EAT[1] = 0x1004 (ordinal-only!)
  oedv.setUint32(expOff + 20, 2, true);
  oedv.setUint32(expOff + 24, 1, true);
  const parsedOrdEat = parseForeignPe(ordEatPe);
  assert.equal(parsedOrdEat.ok, true);
  assert.equal(parsedOrdEat.pe.symbols.some((s) => s.rva === 0x1004), false); // not in named pe.symbols!
  assert.equal(parsedOrdEat.pe.callable_entry_rvas.includes(0x1004), true); // caught in callable_entry_rvas!
  const ordPatchRes = checkAndApplyPeSymbolPatch(ordEatPe, parsedOrdEat.pe, "outer_fn", [0x31, 0xc0, 0xc3]);
  assert.equal(ordPatchRes.ok, false);
  assert.equal(ordPatchRes.code, "pe-patch-overlapping-symbol");

  // 27. Security regression: aliased second executable section mapping the patched file bytes at another
  //     RVA (with AddressOfEntryPoint landing inside the patched file range!) MUST refuse patching!
  const aliasedBase = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [{ name: "outer_fn", bytes: [0x31, 0xc0, 0xc3, 0x90, 0x90, 0x90] }],
  });
  const parsedAliasedBase = parseForeignPe(aliasedBase);
  assert.equal(parsedAliasedBase.ok, true);
  const aliasedPatchPe = new Uint8Array(aliasedBase);
  const apdv = new DataView(aliasedPatchPe.buffer);
  const numSecsOrig = apdv.getUint16(0x46, true);
  const textSecOrig = parsedAliasedBase.pe.sections[0]!;
  // Append a new executable section header aliasing `.text`'s exact file bytes (`raw_ptr`/`raw_size`) at RVA 0x9000!
  apdv.setUint16(0x46, numSecsOrig + 1, true);
  const newSecOff = 0x58 + 240 + numSecsOrig * 40;
  writeAscii(aliasedPatchPe, newSecOff, ".tx1");
  apdv.setUint32(newSecOff + 8, textSecOrig.virtual_size, true);
  apdv.setUint32(newSecOff + 12, 0x9000, true);
  apdv.setUint32(newSecOff + 16, textSecOrig.raw_size, true);
  apdv.setUint32(newSecOff + 20, textSecOrig.raw_ptr, true);
  apdv.setUint32(newSecOff + 36, 0x60000020, true);
  apdv.setUint32(0x58 + 16, 0x9002, true); // AddressOfEntryPoint = 0x9002 -> maps to file textSec.raw_ptr+2 inside `outer_fn`!
  const parsedAliasedPatch = parseForeignPe(aliasedPatchPe);
  assert.equal(parsedAliasedPatch.ok, true);
  const apRes = checkAndApplyPeSymbolPatch(aliasedPatchPe, parsedAliasedPatch.pe, "outer_fn", [0x31, 0xc0, 0xc3]);
  assert.equal(apRes.ok, false);
  assert.equal(apRes.code, "pe-patch-overlapping-symbol");

  // 28. Security regression: TLS callback (DataDirectory[9]) pointing inside `outer_fn`'s span MUST
  //     refuse patching (`pe-patch-overlapping-symbol`)!
  const tlsPatchPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [{ name: "outer_fn", bytes: [0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3] }],
  });
  const parsedTlsBase = parseForeignPe(tlsPatchPe);
  assert.equal(parsedTlsBase.ok, true);
  const tlsRdata = parsedTlsBase.pe.sections.find((s) => s.name === ".rdata")!;
  const tdv = new DataView(tlsPatchPe.buffer);
  // Place IMAGE_TLS_DIRECTORY64 @ rdataOff + 0x300 (RVA rdata.va + 0x300), callback array @ rdataOff + 0x340
  const tlsDirOff = tlsRdata.raw_ptr + 0x300;
  const tlsDirRva = tlsRdata.virtual_address + 0x300;
  const cbArrOff = tlsRdata.raw_ptr + 0x340;
  const cbArrVa = BigInt(parsedTlsBase.pe.image_base + tlsRdata.virtual_address + 0x340);
  tdv.setUint32(0x58 + 112 + 9 * 8, tlsDirRva, true);
  tdv.setUint32(0x58 + 112 + 9 * 8 + 4, 40, true);
  tdv.setBigUint64(tlsDirOff + 24, cbArrVa, true); // AddressOfCallBacks
  tdv.setBigUint64(cbArrOff, BigInt(parsedTlsBase.pe.image_base + 0x1004), true); // callback @ RVA 0x1004 inside outer_fn!
  tdv.setBigUint64(cbArrOff + 8, 0n, true);
  const parsedTls = parseForeignPe(tlsPatchPe);
  assert.equal(parsedTls.ok, true);
  assert.equal(parsedTls.pe.callable_entry_rvas.includes(0x1004), true);
  const tlsPatchRes = checkAndApplyPeSymbolPatch(tlsPatchPe, parsedTls.pe, "outer_fn", [0x31, 0xc0, 0xc3]);
  assert.equal(tlsPatchRes.ok, false);
  assert.equal(tlsPatchRes.code, "pe-patch-overlapping-symbol");

  // 29. Regression (r5110122281): raw COFF .obj with TWO non-overlapping functions in `.text` MUST
  //     allow patching the second function cleanly without double-adding `sec.raw_ptr`!
  const twoCoff = new Uint8Array(0x100);
  const tcdv = new DataView(twoCoff.buffer);
  tcdv.setUint16(0, IMAGE_FILE_MACHINE_AMD64, true);
  tcdv.setUint16(2, 1, true); // 1 section (.text @ raw_ptr 0x3c, size 0x40)
  tcdv.setUint32(8, 0x80, true); // PointerToSymbolTable
  tcdv.setUint32(12, 2, true); // 2 symbols
  writeAscii(twoCoff, 20, ".text");
  tcdv.setUint32(20 + 16, 0x40, true);
  tcdv.setUint32(20 + 20, 0x3c, true);
  tcdv.setUint32(20 + 36, 0x60000020, true);
  // fn1 @ sec+0 (file 0x3c): xor eax, eax; ret (3 bytes + 5 nops)
  twoCoff[0x3c] = 0x31; twoCoff[0x3d] = 0xc0; twoCoff[0x3e] = 0xc3;
  // fn2 @ sec+0x3c (file 0x78): xor eax, eax; ret (note: fn1 file_offset 0x3c + sec.raw_ptr 0x3c == 0x78!)
  twoCoff[0x78] = 0x31; twoCoff[0x79] = 0xc0; twoCoff[0x7a] = 0xc3;
  // sym0 `fn1` @ value 0
  writeAscii(twoCoff, 0x80, "fn1");
  tcdv.setUint32(0x80 + 8, 0, true); tcdv.setInt16(0x80 + 12, 1, true); tcdv.setUint16(0x80 + 14, 0x20, true); twoCoff[0x80 + 16] = 2;
  // sym1 `fn2` @ value 0x3c
  writeAscii(twoCoff, 0x92, "fn2");
  tcdv.setUint32(0x92 + 8, 0x3c, true); tcdv.setInt16(0x92 + 12, 1, true); tcdv.setUint16(0x92 + 14, 0x20, true); twoCoff[0x92 + 16] = 2;
  tcdv.setUint32(0xa4, 4, true); // string table size = 4
  const parsedTwoCoff = parseForeignPe(twoCoff);
  assert.equal(parsedTwoCoff.ok, true);
  const patchFn2 = checkAndApplyPeSymbolPatch(twoCoff, parsedTwoCoff.pe, "fn2", [0x31, 0xc0, 0xc3]);
  assert.equal(patchFn2.ok, true);

  // 30. Audit regression: oversized COFF symbol table (`numSyms > MAX_PE_SYMBOLS`) fails closed (`pe-too-many-symbols`)!
  const hugeSymCoff = new Uint8Array(twoCoff);
  new DataView(hugeSymCoff.buffer).setUint32(12, 300_000, true);
  const parsedHugeSym = parseForeignPe(hugeSymCoff);
  assert.equal(parsedHugeSym.ok, false);
  assert.equal(parsedHugeSym.code, "pe-too-many-symbols");

  // 31. Regression (r5110335506): import thunk array crossing from `.rd0` (file 0x600..0x700, RVA 0x2000..0x2100)
  //     into non-adjacent `.rd1` (file 0x900..0xa00, RVA 0x2100..0x2200) MUST map every thunk by RVA
  //     (catching forbidden `CreateProcessW` in `.rd1` instead of reading zero bytes at file 0x700)!
  const splitThunkPe = new Uint8Array(0x1000);
  const stdv = new DataView(splitThunkPe.buffer);
  splitThunkPe[0] = 0x4d; splitThunkPe[1] = 0x5a;
  stdv.setUint32(0x3c, 0x40, true);
  splitThunkPe[0x40] = 0x50; splitThunkPe[0x41] = 0x45;
  stdv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  stdv.setUint16(0x46, 3, true); // .text, .rd0, .rd1
  stdv.setUint16(0x44 + 16, 240, true);
  stdv.setUint16(0x58, 0x20b, true);
  stdv.setBigUint64(0x58 + 24, 0x140000000n, true);
  stdv.setUint32(0x58 + 108, 16, true);
  // DataDirectory[1] (Import Directory) @ RVA 0x2000, size 40
  stdv.setUint32(0x58 + 112 + 8, 0x2000, true);
  stdv.setUint32(0x58 + 112 + 12, 40, true);
  const ststbl = 0x58 + 240;
  // .text @ file 0x400..0x410 -> RVA 0x1000 (`xor eax, eax; ret`)
  writeAscii(splitThunkPe, ststbl, ".text");
  stdv.setUint32(ststbl + 8, 0x10, true); stdv.setUint32(ststbl + 12, 0x1000, true);
  stdv.setUint32(ststbl + 16, 0x10, true); stdv.setUint32(ststbl + 20, 0x400, true);
  stdv.setUint32(ststbl + 36, 0x60000020, true);
  splitThunkPe[0x400] = 0x31; splitThunkPe[0x401] = 0xc0; splitThunkPe[0x402] = 0xc3;
  // .rd0 @ file 0x600..0x700 -> RVA 0x2000..0x2100
  writeAscii(splitThunkPe, ststbl + 40, ".rd0");
  stdv.setUint32(ststbl + 40 + 8, 0x100, true); stdv.setUint32(ststbl + 40 + 12, 0x2000, true);
  stdv.setUint32(ststbl + 40 + 16, 0x100, true); stdv.setUint32(ststbl + 40 + 20, 0x600, true);
  stdv.setUint32(ststbl + 40 + 36, 0x40000040, true);
  // .rd1 @ file 0x900..0xa00 (NON-ADJACENT in file!) -> RVA 0x2100..0x2200 (CONTIGUOUS in RVA!)
  writeAscii(splitThunkPe, ststbl + 80, ".rd1");
  stdv.setUint32(ststbl + 80 + 8, 0x100, true); stdv.setUint32(ststbl + 80 + 12, 0x2100, true);
  stdv.setUint32(ststbl + 80 + 16, 0x100, true); stdv.setUint32(ststbl + 80 + 20, 0x900, true);
  stdv.setUint32(ststbl + 80 + 36, 0x40000040, true);
  // Import descriptor @ 0x600 (RVA 0x2000): ILT = 0x20f8 (last 8B of .rd0!), Name = 0x2040, IAT = 0x20f8
  stdv.setUint32(0x600, 0x20f8, true);
  stdv.setUint32(0x600 + 12, 0x2040, true);
  stdv.setUint32(0x600 + 16, 0x20f8, true);
  writeAscii(splitThunkPe, 0x640, "KERNEL32.dll");
  // Hint/Name 1 @ 0x660 (RVA 0x2060): ExitProcess (benign)
  writeAscii(splitThunkPe, 0x662, "ExitProcess");
  // Hint/Name 2 @ 0x940 (RVA 0x2140): CreateProcessW (FORBIDDEN!)
  writeAscii(splitThunkPe, 0x942, "CreateProcessW");
  // ILT[0] @ 0x6f8 (RVA 0x20f8, end of .rd0) -> RVA 0x2060 (ExitProcess)
  stdv.setUint32(0x6f8, 0x2060, true);
  // (file 0x700..0x708 is ALL ZEROS! Old file-offset reader stopped here and missed ILT[1]!)
  // ILT[1] @ 0x900 (RVA 0x2100, start of .rd1!) -> RVA 0x2140 (CreateProcessW)
  stdv.setUint32(0x900, 0x2140, true);
  // ILT[2] @ 0x908 (RVA 0x2108) -> 0 (terminator)
  const parsedSplitThunk = parseForeignPe(splitThunkPe);
  assert.equal(parsedSplitThunk.ok, true);
  assert.equal(parsedSplitThunk.pe.imports.some((im) => im.name === "CreateProcessW"), true);
  const verSplitThunk = verifyForeignPeContainer(splitThunkPe, { allowedApis: ["ExitProcess"] });
  assert.equal(verSplitThunk.ok, false);
  assert.equal(verSplitThunk.code, "pe-policy-refused");

  // 32. Regression (r5110578853): import name spanning RVA-contiguous sections `.rd0` -> `.rd1` with
  //     non-adjacent file offsets (`"Create"` at end of `.rd0`, decoy `"FileW\0"` in raw file slack
  //     right after `.rd0`, real `"ProcessW\0"` at start of `.rd1`) MUST read `"CreateProcessW"` and refuse!
  const splitNamePe = new Uint8Array(splitThunkPe);
  const sndv = new DataView(splitNamePe.buffer);
  // Put single ILT entry at RVA 0x2080 (file 0x680) pointing to Hint/Name at RVA 0x20f8 (file 0x6f8):
  //   0x6f8..0x6fa = 2-byte hint (0), 0x6fa..0x700 = "Create" (last 6 bytes of .rd0!)
  //   0x700..0x706 = decoy "FileW\0" in UNMAPPED file slack right after .rd0!
  //   0x900..0x909 = real "ProcessW\0" at start of .rd1 (RVA 0x2100)!
  sndv.setUint32(0x600, 0x2080, true); // ILT RVA = 0x2080
  sndv.setUint32(0x600 + 16, 0x2080, true); // IAT RVA = 0x2080
  sndv.setUint32(0x680, 0x20f8, true); // ILT[0] -> Hint/Name RVA 0x20f8
  sndv.setUint32(0x684, 0, true);
  sndv.setUint32(0x688, 0, true); // ILT[1] = 0 terminator
  splitNamePe[0x6f8] = 0; splitNamePe[0x6f9] = 0;
  writeAscii(splitNamePe, 0x6fa, "Create");
  writeAscii(splitNamePe, 0x700, "FileW");
  splitNamePe[0x705] = 0;
  writeAscii(splitNamePe, 0x900, "ProcessW");
  splitNamePe[0x908] = 0;
  const parsedSplitName = parseForeignPe(splitNamePe);
  assert.equal(parsedSplitName.ok, true);
  assert.deepEqual(parsedSplitName.pe.imports.map((im) => im.name), ["CreateProcessW"]);
  const verSplitName = verifyForeignPeContainer(splitNamePe, { allowedApis: ["CreateFileW"] });
  assert.equal(verSplitName.ok, false);
  assert.equal(verSplitName.code, "pe-policy-refused");

  // 33. Security regression (DoS): PE32+ with 200 sections and 30,000 export name pointers all aliasing
  //     ONE 500-char string in the LAST section (.s199) MUST resolve once per string and finish fast (< 500ms)!
  const numManySecs = 200;
  const numManyNames = 30000;
  const dosSecTblOff = 0x58 + 240;
  const expDirFileOff = 0x4000;
  const eatFileOff = expDirFileOff + 40;
  const namePtrFileOff = eatFileOff + 16;
  const ordTblFileOff = namePtrFileOff + numManyNames * 4;
  const lastSecFileOff = ordTblFileOff + numManyNames * 2 + 0x100;
  const dosExpPe = new Uint8Array(lastSecFileOff + 0x1000);
  const dedv = new DataView(dosExpPe.buffer);
  dosExpPe[0] = 0x4d; dosExpPe[1] = 0x5a;
  dedv.setUint32(0x3c, 0x40, true);
  dosExpPe[0x40] = 0x50; dosExpPe[0x41] = 0x45;
  dedv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
  dedv.setUint16(0x46, numManySecs, true);
  dedv.setUint16(0x44 + 16, 240, true);
  dedv.setUint16(0x58, 0x20b, true);
  dedv.setBigUint64(0x58 + 24, 0x140000000n, true);
  dedv.setUint32(0x58 + 108, 16, true);
  // DataDirectory[0] (Export Directory) @ RVA 0x10000 (section 0), size 40
  dedv.setUint32(0x58 + 112, 0x10000, true);
  dedv.setUint32(0x58 + 116, 40, true);
  // Section 0: holds Export Directory, EAT, NamePtrs, OrdTable (RVA 0x10000, file 0x4000, size lastSecFileOff - 0x4000)
  writeAscii(dosExpPe, dosSecTblOff, ".s0");
  const sec0Sz = lastSecFileOff - expDirFileOff;
  dedv.setUint32(dosSecTblOff + 8, sec0Sz, true);
  dedv.setUint32(dosSecTblOff + 12, 0x10000, true);
  dedv.setUint32(dosSecTblOff + 16, sec0Sz, true);
  dedv.setUint32(dosSecTblOff + 20, expDirFileOff, true);
  dedv.setUint32(dosSecTblOff + 36, 0x40000040, true);
  // Sections 1..198: dummy sections before the last section
  for (let s = 1; s < numManySecs - 1; s++) {
    const so = dosSecTblOff + s * 40;
    writeAscii(dosExpPe, so, `.s${String(s)}`);
    dedv.setUint32(so + 8, 0x10, true);
    dedv.setUint32(so + 12, 0x100000 + s * 0x1000, true);
    dedv.setUint32(so + 16, 0x10, true);
    dedv.setUint32(so + 20, expDirFileOff, true);
    dedv.setUint32(so + 36, 0x40000040, true);
  }
  // Last section (.s199): holds the 500-char string @ RVA 0x400000, file lastSecFileOff
  const lastSo = dosSecTblOff + (numManySecs - 1) * 40;
  writeAscii(dosExpPe, lastSo, ".s199");
  dedv.setUint32(lastSo + 8, 0x400, true);
  dedv.setUint32(lastSo + 12, 0x400000, true);
  dedv.setUint32(lastSo + 16, 0x400, true);
  dedv.setUint32(lastSo + 20, lastSecFileOff, true);
  dedv.setUint32(lastSo + 36, 0x60000020, true);
  // Write 500-char export name at lastSecFileOff + 0x10 (RVA 0x400010) and `ret` at lastSecFileOff (RVA 0x400000)
  dosExpPe[lastSecFileOff] = 0xc3;
  for (let c = 0; c < 500; c++) dosExpPe[lastSecFileOff + 0x10 + c] = 0x61; // 'a' * 500
  dosExpPe[lastSecFileOff + 0x10 + 500] = 0;
  // Populate Export Directory @ expDirFileOff
  dedv.setUint32(expDirFileOff + 20, 1, true); // NumberOfFunctions = 1
  dedv.setUint32(expDirFileOff + 24, numManyNames, true); // NumberOfNames = 30,000
  dedv.setUint32(expDirFileOff + 28, 0x10000 + (eatFileOff - expDirFileOff), true);
  dedv.setUint32(expDirFileOff + 32, 0x10000 + (namePtrFileOff - expDirFileOff), true);
  dedv.setUint32(expDirFileOff + 36, 0x10000 + (ordTblFileOff - expDirFileOff), true);
  dedv.setUint32(eatFileOff, 0x400000, true); // EAT[0] -> RVA 0x400000
  for (let i = 0; i < numManyNames; i++) {
    dedv.setUint32(namePtrFileOff + i * 4, 0x400010, true); // ALL 30,000 alias the 500-char string in .s199!
    dedv.setUint16(ordTblFileOff + i * 2, 0, true);
  }
  const tExpDos = Date.now();
  const parsedExpDos = parseForeignPe(dosExpPe);
  const expDosMs = Date.now() - tExpDos;
  assert.equal(parsedExpDos.ok, true);
  assert.equal(expDosMs < 1000, true, `30,000 aliased export strings took too long: ${String(expDosMs)}ms`);

  // 34. Security regression (Finding #1): base relocation (`DataDirectory[5]`) overlapping the patched
  //     symbol span MUST cause `checkAndApplyPeSymbolPatch` to refuse fail-closed (`pe-patch-reloc-overlap`)!
  const relocPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [{ name: "target_fn", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3, 0x90, 0x90, 0x90] }],
  });
  const parsedRelocBase = parseForeignPe(relocPe);
  assert.equal(parsedRelocBase.ok, true);
  const relRdata = parsedRelocBase.pe.sections.find((s) => s.name === ".rdata")!;
  const rdv = new DataView(relocPe.buffer);
  // Put one 12-byte base-relocation block @ rdataOff + 0x380 (RVA rdata.va + 0x380):
  //   pageRva = 0x1000, blockSize = 12, entry0 = (10 << 12) | 0x002 (DIR64 at RVA 0x1002 inside target_fn!), entry1 = 0 (pad)
  const relOff = relRdata.raw_ptr + 0x380;
  const relRva = relRdata.virtual_address + 0x380;
  rdv.setUint32(0x58 + 112 + 5 * 8, relRva, true);
  rdv.setUint32(0x58 + 112 + 5 * 8 + 4, 12, true);
  rdv.setUint32(relOff, 0x1000, true);
  rdv.setUint32(relOff + 4, 12, true);
  rdv.setUint16(relOff + 8, (10 << 12) | 0x002, true);
  rdv.setUint16(relOff + 10, 0, true);
  const parsedReloc = parseForeignPe(relocPe);
  assert.equal(parsedReloc.ok, true);
  const relPatchRes = checkAndApplyPeSymbolPatch(relocPe, parsedReloc.pe, "target_fn", [0x31, 0xc0, 0xc3]);
  assert.equal(relPatchRes.ok, false);
  assert.equal(relPatchRes.code, "pe-patch-reloc-overlap");

  // 35. Security regression (Finding #2): Import Directory with valid RVA != 0 and Size == 0 MUST STILL
  //     be walked and enforced by verify-pe (catching forbidden `CreateProcessW`!)
  const zeroSizeImpPe = new Uint8Array(splitThunkPe);
  // Set DataDirectory[1].Size = 0 while keeping DataDirectory[1].VirtualAddress = 0x2000!
  new DataView(zeroSizeImpPe.buffer).setUint32(0x58 + 112 + 12, 0, true);
  const parsedZeroImp = parseForeignPe(zeroSizeImpPe);
  assert.equal(parsedZeroImp.ok, true);
  assert.equal(parsedZeroImp.pe.imports.some((im) => im.name === "CreateProcessW"), true);
  const verZeroImp = verifyForeignPeContainer(zeroSizeImpPe, { allowedApis: ["ExitProcess"] });
  assert.equal(verZeroImp.ok, false);
  assert.equal(verZeroImp.code, "pe-policy-refused");

  // 36. Security regression (Finding #3): x64 PE with unverified `ret` (`push rax; ret` gadget) alongside
  //     embedded `0f 05` inside `mov eax, 0x050f9090; ret` MUST NOT exempt embedded bytes -> refused!
  const ropEmbPe = buildSyntheticPeImage({
    machine: IMAGE_FILE_MACHINE_AMD64,
    functions: [
      { name: "rop_ret", bytes: [0x50, 0xc3] }, // push rax; ret
      { name: "emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
    ],
  });
  const verRopEmb = verifyForeignPeContainer(ropEmbPe);
  assert.equal(verRopEmb.ok, false);
  assert.equal(verRopEmb.code, "pe-policy-refused");

  // 37. Security regression (Finding #1 DoS): base-relocation block with SizeOfBlock === 0 and huge
  //     declared directory size over a giant virtual section MUST fail closed fast (< 200ms, no GiB alloc)!
  const hugeRelocPe = new Uint8Array(relocPe);
  const hrdv = new DataView(hugeRelocPe.buffer);
  // Set .rdata VirtualSize to 0x40000000 (1 GiB), DataDirectory[5].Size = 0x40000000, and blockSize = 0!
  const rdataIdx = parsedRelocBase.pe.sections.findIndex((s) => s.name === ".rdata");
  hrdv.setUint32(0x58 + 240 + rdataIdx * 40 + 8, 0x40000000, true);
  hrdv.setUint32(0x58 + 112 + 5 * 8 + 4, 0x40000000, true);
  hrdv.setUint32(relOff + 4, 0, true); // SizeOfBlock = 0!
  const tRelDos = Date.now();
  const parsedHugeRel = parseForeignPe(hugeRelocPe);
  const relDosMs = Date.now() - tRelDos;
  assert.equal(parsedHugeRel.ok, true);
  assert.equal(parsedHugeRel.pe.has_unparseable_relocs, true);
  assert.equal(relDosMs < 500, true, `huge virtual reloc dir took too long: ${String(relDosMs)}ms`);
  assert.equal(checkAndApplyPeSymbolPatch(hugeRelocPe, parsedHugeRel.pe, "target_fn", [0x31, 0xc0, 0xc3]).ok, false);
});

test("security sweep (PE/COFF): CFG loader writes (#8), COFF link-time relocations on patch (#14), and writable IAT hiding traps (#15)", () => {
  // #8: IMAGE_LOAD_CONFIG_DIRECTORY64 CFG/XFG/Memcpy loader-written pointers & DVRT overlapping proved symbol bytes
  const buildPeWithLoadConfig = (mutateLc: (dv: DataView, lcOff: number, imageBase: bigint) => void): Uint8Array => {
    const pe = buildSyntheticPeImage({
      machine: IMAGE_FILE_MACHINE_AMD64,
      functions: [{ name: "target_fn", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3, 0x90, 0x90, 0x90] }],
    });
    const parsed0 = parseForeignPe(pe);
    assert.equal(parsed0.ok, true);
    const rdata = parsed0.pe.sections.find((s) => s.name === ".rdata")!;
    const lcOff = rdata.raw_ptr + 0x200;
    const lcRva = rdata.virtual_address + 0x200;
    const dv = new DataView(pe.buffer);
    // DataDirectory[10] = Load Config Directory (opt header starts at 0x58, data dirs at 0x58 + 112)
    dv.setUint32(0x58 + 112 + 10 * 8, lcRva, true);
    dv.setUint32(0x58 + 112 + 10 * 8 + 4, 320, true);
    dv.setUint32(lcOff, 320, true); // Size = 320
    mutateLc(dv, lcOff, BigInt(parsed0.pe.image_base));
    return pe;
  };

  // Positive check: GuardCFCheckFunctionPointer in .rdata (non-overlapping RVA 0x2180) passes
  const okCfgPe = buildPeWithLoadConfig((dv, lcOff, ib) => {
    dv.setBigUint64(lcOff + 112, ib + 0x2180n, true);
  });
  const pOkCfg = parseForeignPe(okCfgPe);
  assert.equal(pOkCfg.ok, true);
  const symOkCfg = resolvePeSymbol(okCfgPe, pOkCfg.pe, "target_fn");
  assert.equal(symOkCfg.ok, true);
  assert.equal(checkPeSymbolRelocationFree(pOkCfg.pe, symOkCfg.symbol).ok, true);

  // Negative checks: GuardCFCheckFunctionPointer (+112), GuardCFDispatchFunctionPointer (+120),
  // GuardXFGCheckFunctionPointer (+280), GuardMemcpyFunctionPointer (+312), and DVRT (+192)
  for (const [label, fieldOff, targetRva] of [
    ["GuardCFCheckFunctionPointer", 112, 0x1000n],
    ["GuardCFDispatchFunctionPointer", 120, 0x1000n],
    ["GuardXFGCheckFunctionPointer", 280, 0x1000n],
    ["GuardMemcpyFunctionPointer", 312, 0x1000n],
    ["DynamicValueRelocTable", 192, 0x2380n],
  ] as const) {
    const badCfgPe = buildPeWithLoadConfig((dv, lcOff, ib) => {
      dv.setBigUint64(lcOff + fieldOff, ib + targetRva, true);
    });
    const pBad = parseForeignPe(badCfgPe);
    assert.equal(pBad.ok, true, label);
    const symBad = resolvePeSymbol(badCfgPe, pBad.pe, "target_fn");
    assert.equal(symBad.ok, true, label);
    const rfRes = checkPeSymbolRelocationFree(pBad.pe, symBad.symbol);
    assert.equal(rfRes.ok, false, `${label} must fail checkPeSymbolRelocationFree`);
    assert.equal(rfRes.code, "pe-symbol-reloc-overlap");
    const patchRes = checkAndApplyPeSymbolPatch(badCfgPe, pBad.pe, "target_fn", [0x31, 0xc0, 0xc3]);
    assert.equal(patchRes.ok, false, `${label} must fail checkAndApplyPeSymbolPatch`);
    assert.equal(patchRes.code, "pe-patch-reloc-overlap");
  }

  // Also test GuardCFFunctionTable (+128/+136) overlapping proved bytes
  const badGuardTblPe = buildPeWithLoadConfig((dv, lcOff, ib) => {
    dv.setBigUint64(lcOff + 128, ib + 0x1000n, true); // GuardCFFunctionTable points onto target_fn!
    dv.setBigUint64(lcOff + 136, 1n, true); // GuardCFFunctionCount = 1
  });
  const pBadTbl = parseForeignPe(badGuardTblPe);
  assert.equal(pBadTbl.ok, true);
  const symBadTbl = resolvePeSymbol(badGuardTblPe, pBadTbl.pe, "target_fn");
  assert.equal(symBadTbl.ok, true);
  const badTblRes = checkPeSymbolRelocationFree(pBadTbl.pe, symBadTbl.symbol);
  assert.equal(badTblRes.ok, false);
  assert.equal(badTblRes.code, "pe-symbol-reloc-overlap");

  // #14: COFF .obj patch check MUST refuse sections with link-time COFF relocations (`NumberOfRelocations > 0`
  //      or `IMAGE_SCN_LNK_NRELOC_OVFL`)!
  const buildCoffObj = (machine: number, codeBytes: readonly number[], numRelocs: number, relocOverflow: boolean): Uint8Array => {
    const symOff = 60 + codeBytes.length;
    const buf = new Uint8Array(symOff + 18 + 4);
    const dv = new DataView(buf.buffer);
    dv.setUint16(0, machine, true);
    dv.setUint16(2, 1, true); // 1 section
    dv.setUint32(8, symOff, true);
    dv.setUint32(12, 1, true);
    dv.setUint16(16, 0, true);
    writeAscii(buf, 20, ".text");
    dv.setUint32(20 + 16, codeBytes.length, true); // SizeOfRawData
    dv.setUint32(20 + 20, 60, true); // PointerToRawData
    dv.setUint16(20 + 32, numRelocs, true); // NumberOfRelocations
    dv.setUint32(20 + 36, 0x60000020 | (relocOverflow ? 0x01000000 : 0), true);
    for (let i = 0; i < codeBytes.length; i++) buf[60 + i] = codeBytes[i]!;
    writeAscii(buf, symOff, "leaf_fn");
    dv.setUint32(symOff + 8, 0, true);
    dv.setInt16(symOff + 12, 1, true);
    dv.setUint16(symOff + 14, 0x20, true);
    buf[symOff + 16] = 2; // EXTERNAL
    dv.setUint32(symOff + 18, 4, true);
    return buf;
  };
  const coffCleanX64 = buildCoffObj(IMAGE_FILE_MACHINE_AMD64, [0x48, 0x8d, 0x41, 0x01, 0xc3], 0, false);
  const pCoffClean = parseForeignPe(coffCleanX64);
  assert.equal(pCoffClean.ok, true);
  assert.equal(checkAndApplyPeSymbolPatch(coffCleanX64, pCoffClean.pe, "leaf_fn", [0x31, 0xc0, 0xc3]).ok, true);

  const coffRelocX64 = buildCoffObj(IMAGE_FILE_MACHINE_AMD64, [0x48, 0x8d, 0x41, 0x01, 0xc3], 1, false);
  const pCoffReloc = parseForeignPe(coffRelocX64);
  assert.equal(pCoffReloc.ok, true);
  const coffRelPatch = checkAndApplyPeSymbolPatch(coffRelocX64, pCoffReloc.pe, "leaf_fn", [0x31, 0xc0, 0xc3]);
  assert.equal(coffRelPatch.ok, false);
  assert.equal(coffRelPatch.code, "pe-patch-reloc-overlap");

  const coffOvflArm = buildCoffObj(IMAGE_FILE_MACHINE_ARM64, [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6], 0, true);
  const pCoffOvfl = parseForeignPe(coffOvflArm);
  assert.equal(pCoffOvfl.ok, true);
  const coffOvflPatch = checkAndApplyPeSymbolPatch(coffOvflArm, pCoffOvfl.pe, "leaf_fn", [0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(coffOvflPatch.ok, false);
  assert.equal(coffOvflPatch.code, "pe-patch-reloc-overlap");

  // #15: Writable IAT slot MUST NOT exempt `jmp qword ptr [rip + iat]` from indirect-jump uncertainty,
  //      so embedded `0f 05` kernel traps CANNOT be hidden behind a writable IAT!
  const buildPeWithIatSection = (iatWritable: boolean): Uint8Array => {
    const out = new Uint8Array(0x4000);
    const dv = new DataView(out.buffer);
    out[0] = 0x4d; out[1] = 0x5a;
    dv.setUint32(0x3c, 0x40, true);
    out[0x40] = 0x50; out[0x41] = 0x45;
    dv.setUint16(0x44, IMAGE_FILE_MACHINE_AMD64, true);
    dv.setUint16(0x46, 3, true); // .text, .rdata (imports), .iatsec (IAT)
    dv.setUint16(0x54, 240, true);
    dv.setUint16(0x56, 0x0022, true);
    const opt = 0x58;
    dv.setUint16(opt, 0x20b, true);
    dv.setUint32(opt + 16, 0x1000, true);
    dv.setBigUint64(opt + 24, 0x140000000n, true);
    dv.setUint32(opt + 32, 0x1000, true);
    dv.setUint32(opt + 36, 0x200, true);
    dv.setUint32(opt + 56, 0x4000, true);
    dv.setUint32(opt + 60, 0x400, true);
    dv.setUint16(opt + 70, IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT, true);
    dv.setUint32(opt + 108, 16, true);
    // DataDirectory[0] = Export Directory at RVA 0x2100 (size 0x100) so `fn_entry` is symbolized
    dv.setUint32(opt + 112 + 0, 0x2100, true);
    dv.setUint32(opt + 112 + 4, 0x100, true);
    // DataDirectory[1] = Import Directory at RVA 0x2000 (size 40)
    dv.setUint32(opt + 112 + 8, 0x2000, true);
    dv.setUint32(opt + 112 + 12, 40, true);
    // Sections at opt + 240
    const s0 = opt + 240;
    // .text @ RVA 0x1000, file 0x1000 (11 bytes exact, no `ret`!)
    writeAscii(out, s0, ".text");
    dv.setUint32(s0 + 8, 11, true); dv.setUint32(s0 + 12, 0x1000, true);
    dv.setUint32(s0 + 16, 11, true); dv.setUint32(s0 + 20, 0x1000, true);
    dv.setUint32(s0 + 36, 0x60000020, true); // R | X | CODE
    // .rdata @ RVA 0x2000, file 0x2000 (import descriptor + ILT + strings + export dir)
    const s1 = s0 + 40;
    writeAscii(out, s1, ".rdata");
    dv.setUint32(s1 + 8, 0x1000, true); dv.setUint32(s1 + 12, 0x2000, true);
    dv.setUint32(s1 + 16, 0x1000, true); dv.setUint32(s1 + 20, 0x2000, true);
    dv.setUint32(s1 + 36, 0x40000040, true); // R | INITIALIZED_DATA
    // .iatsec @ RVA 0x3000, file 0x3000 (holds IAT slot at 0x3000)
    const s2 = s1 + 40;
    writeAscii(out, s2, ".iatsec");
    dv.setUint32(s2 + 8, 0x1000, true); dv.setUint32(s2 + 12, 0x3000, true);
    dv.setUint32(s2 + 16, 0x1000, true); dv.setUint32(s2 + 20, 0x3000, true);
    dv.setUint32(s2 + 36, iatWritable ? 0xc0000040 : 0x40000040, true); // R|W vs R-only!
    // Code @ 0x1000 (11 bytes, tail-jumps straight to ExitProcess IAT with zero `ret`):
    //   0x1000..0x1005: `mov eax, 0x050f9090` (`b8 90 90 0f 05`) (embedded 0f 05!)
    //   0x1005..0x100b: `jmp qword ptr [rip + 0x1ff5]` (`ff 25 f5 1f 00 00`) -> RVA 0x100b + 0x1ff5 = 0x3000 (IAT!)
    out.set([0xb8, 0x90, 0x90, 0x0f, 0x05, 0xff, 0x25, 0xf5, 0x1f, 0x00, 0x00], 0x1000);
    // Export directory @ 0x2100 exporting `fn_entry` -> RVA 0x1000
    dv.setUint32(0x2110, 1, true); // OrdinalBase
    dv.setUint32(0x2114, 1, true); // NumberOfFunctions
    dv.setUint32(0x2118, 1, true); // NumberOfNames
    dv.setUint32(0x211c, 0x2140, true); // AddressOfFunctions
    dv.setUint32(0x2120, 0x2148, true); // AddressOfNames
    dv.setUint32(0x2124, 0x2150, true); // AddressOfNameOrdinals
    dv.setUint32(0x2140, 0x1000, true);
    dv.setUint32(0x2148, 0x2160, true);
    dv.setUint16(0x2150, 0, true);
    writeAscii(out, 0x2160, "fn_entry");
    // Import descriptor @ 0x2000: OriginalFirstThunk=0x2040, Name=0x2080, FirstThunk(IAT)=0x3000
    dv.setUint32(0x2000, 0x2040, true);
    dv.setUint32(0x200c, 0x2080, true);
    dv.setUint32(0x2010, 0x3000, true);
    // ILT @ 0x2040 -> Hint/Name @ 0x20a0
    dv.setBigUint64(0x2040, 0x20a0n, true);
    dv.setBigUint64(0x3000, 0x20a0n, true);
    writeAscii(out, 0x2080, "KERNEL32.dll");
    dv.setUint16(0x20a0, 0, true);
    writeAscii(out, 0x20a2, "ExitProcess");
    return out;
  };
  const writableIatPe = buildPeWithIatSection(true);
  const verWritableIat = verifyForeignPeContainer(writableIatPe, { allowedApis: ["ExitProcess"] });
  assert.equal(verWritableIat.ok, false, "writable IAT target must disable embedded 0f 05 exemption and fail verify-pe");
  assert.equal(verWritableIat.code, "pe-policy-refused");

  const roIatPe = buildPeWithIatSection(false);
  const verRoIat = verifyForeignPeContainer(roIatPe, { allowedApis: ["ExitProcess"] });
  assert.equal(verRoIat.ok, true, "read-only IAT target should still verify cleanly");
});

test("expanded Win32/UCRT/WS2_32 catalog: uniqueness, shim parity, tier classification on x64 & ARM64, and forbidden-API preservation", () => {
  // 1. Catalog has zero duplicate API names
  const seen = new Set<string>();
  for (const entry of WIN32_API_CATALOG) {
    assert.equal(seen.has(entry.name), false, `duplicate Win32 API entry: ${entry.name}`);
    seen.add(entry.name);
  }

  // 2. Every import used by zerolang's own Win32 x86-64 and ARM64 shims is cataloged & non-forbidden
  const allShimImports = [
    ...WIN32_X64_KERNEL32_IMPORTS,
    ...WIN32_X64_BCRYPT_IMPORTS,
    ...WIN32_X64_WS2_32_IMPORTS,
    ...WIN32_ARM64_KERNEL32_IMPORTS,
    ...WIN32_ARM64_BCRYPT_IMPORTS,
    ...WIN32_ARM64_WS2_32_IMPORTS,
  ];
  for (const api of allShimImports) {
    const entry = lookupWin32Api(api);
    assert.notEqual(entry, null, `shim import "${api}" must be in WIN32_API_CATALOG`);
    assert.notEqual(entry!.tier, "forbidden", `shim import "${api}" must not be forbidden`);
  }

  // 3. Positive x86-64 & ARM64 parity: routine KERNEL32/UCRT/WS2_32 APIs classify into proper tiers
  //    (no longer "unknown") and verify cleanly with matching `--allow-apis`
  const expectedTiers: readonly [string, string][] = [
    ["_errno", "t0-safe"],
    ["__stdio_common_vsprintf", "t0-safe"],
    ["sin", "t0-safe"],
    ["sqrt", "t0-safe"],
    ["isalnum", "t0-safe"],
    ["WideCharToMultiByte", "t0-safe"],
    ["MultiByteToWideChar", "t0-safe"],
    ["GetSystemTimePreciseAsFileTime", "t0-safe"],
    ["SetErrorMode", "t0-ext"],
    ["CreateWaitableTimerExW", "t0-ext"],
    ["SetWaitableTimer", "t0-ext"],
    ["GetCurrentDirectoryW", "t1-fs-ro"],
    ["CreateHardLinkW", "t2-fs-rw"],
    ["CreateSymbolicLinkW", "t2-fs-rw"],
    ["SetFileTime", "t2-fs-rw"],
    ["WSAGetLastError", "t5-net"],
    ["ioctlsocket", "t5-net"],
    ["WSAPoll", "t5-net"],
    ["inet_pton", "t5-net"],
    ["freeaddrinfo", "t5-net"],
  ];

  for (const machine of [IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64] as const) {
    const fnBytes =
      machine === IMAGE_FILE_MACHINE_AMD64
        ? [0x31, 0xc0, 0xc3]
        : [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
    const pe = buildSyntheticPeImage({
      machine,
      functions: [{ name: "entry_fn", bytes: fnBytes }],
      imports: [
        {
          dll: "KERNEL32.dll",
          names: [
            "WideCharToMultiByte",
            "MultiByteToWideChar",
            "GetSystemTimePreciseAsFileTime",
            "SetErrorMode",
            "GetCurrentDirectoryW",
            "CreateHardLinkW",
            "SetFileTime",
          ],
        },
        {
          dll: "ucrtbase.dll",
          names: ["_errno", "__stdio_common_vsprintf", "sin", "sqrt", "isalnum"],
        },
        {
          dll: "WS2_32.dll",
          names: ["WSAGetLastError", "ioctlsocket", "WSAPoll", "inet_pton", "freeaddrinfo"],
        },
      ],
    });
    const inv = buildForeignPeSyscallInventory(pe);
    assert.equal(inv.ok, true);
    assert.equal(inv.forbidden_import_count, 0);
    const tierByName = new Map<string, string>();
    for (const imp of inv.imports) tierByName.set(imp.name, imp.tier);
    for (const [api, tier] of expectedTiers) {
      assert.equal(lookupWin32Api(api)?.tier, tier, `lookupWin32Api("${api}") tier`);
      if (tierByName.has(api)) {
        assert.equal(tierByName.get(api), tier, `inventory tier for ${api} on machine 0x${machine.toString(16)}`);
      }
    }
    const verOk = verifyForeignPeContainer(pe, { allowedApis: inv.conditional_apis, requireHardening: true });
    assert.equal(verOk.ok, true);

    // Negative: uncataloged API stays tier="unknown" and is refused when omitted from allowedApis
    const unknownPe = buildSyntheticPeImage({
      machine,
      functions: [{ name: "entry_fn", bytes: fnBytes }],
      imports: [{ dll: "VENDOR.dll", names: ["MysteryVendorApi"] }],
    });
    const invUnk = buildForeignPeSyscallInventory(unknownPe);
    assert.equal(invUnk.ok, true);
    assert.equal(invUnk.imports[0]!.tier, "unknown");
    assert.equal(verifyForeignPeContainer(unknownPe, { allowedApis: ["ExitProcess"] }).ok, false);

    // Negative: callback-taking / control-transfer Win32 APIs stay excluded from the catalog
    for (const omittedApi of [
      "FlsAlloc",
      "CopyFileExA",
      "CopyFileExW",
      "WSASend",
      "WSARecv",
      "WSAAccept",
      "WSAIoctl",
      "RtlUnwindEx",
      "_crt_at_quick_exit",
      "DuplicateHandle",
      "FlushInstructionCache",
      "SetFileValidData",
    ]) {
      assert.equal(lookupWin32Api(omittedApi), null, `${omittedApi} must not be in WIN32_API_CATALOG`);
    }

    // Negative: permanently forbidden Win32 APIs stay forbidden and refused even if passed to allowedApis!
    for (const forbidApi of [
      "CreateProcessW",
      "LoadLibraryW",
      "GetProcAddress",
      "VirtualAllocEx",
      "WriteProcessMemory",
      "CreateRemoteThread",
      "OpenProcessToken",
      "AdjustTokenPrivileges",
      "CreateServiceW",
      "RegSetValueExW",
      "NtCreateUserProcess",
    ]) {
      assert.equal(isPermanentlyForbiddenWin32Api(forbidApi), true, `${forbidApi} must stay permanently forbidden`);
      const badPe = buildSyntheticPeImage({
        machine,
        functions: [{ name: "entry_fn", bytes: fnBytes }],
        imports: [{ dll: "KERNEL32.dll", names: [forbidApi] }],
      });
      const rDefault = verifyForeignPeContainer(badPe);
      assert.equal(rDefault.ok, false);
      assert.equal(rDefault.code, "pe-policy-refused");
      const rOverride = verifyForeignPeContainer(badPe, { allowedApis: [forbidApi] });
      assert.equal(rOverride.ok, false);
      assert.equal(rOverride.code, "pe-api-policy-invalid");
    }
  }
});
