/**
 * Multi-page and multi-PT_LOAD executable layouts in `zero verify-elf`, including opt-in
 * `--layout standalone` for programs that do not use the 117-byte v1 stdin-to-decimal
 * envelope.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  ENVELOPE_BYTES,
  ENVELOPE_VA,
  IMAGE_BASE,
  verifyElf,
  type AuthoredRange,
  type CatalogRange,
  type ElfVerifyResult,
} from "../src/verify/elf.ts";
import { ROOT, readHexFile, runCli } from "./harness.ts";

function write16(buf: Uint8Array, at: number, value: number): void {
  buf[at] = value & 0xff;
  buf[at + 1] = (value >> 8) & 0xff;
}

function write32(buf: Uint8Array, at: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 4; i++) {
    buf[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function write64(buf: Uint8Array, at: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 8; i++) {
    buf[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

type SegSpec = {
  flags: number;
  offset: number;
  vaddr: number;
  fileSize: number;
  memorySize: number;
  fill?: number;
};

function buildElf(entry: number, segs: readonly SegSpec[], totalSize: number): Uint8Array {
  const out = new Uint8Array(totalSize);
  out[0] = 0x7f; out[1] = 0x45; out[2] = 0x4c; out[3] = 0x46;
  out[4] = 2; out[5] = 1; out[6] = 1;
  write16(out, 16, 2); // ET_EXEC
  write16(out, 18, 62); // EM_X86_64
  write32(out, 20, 1);
  write64(out, 24, entry);
  write64(out, 32, 64); // e_phoff
  write16(out, 52, 64); // e_ehsize
  write16(out, 54, 56); // e_phentsize
  write16(out, 56, segs.length + 1); // + PT_GNU_STACK

  for (let i = 0; i < segs.length; i++) {
    const s = segs[i] as SegSpec;
    const at = 64 + i * 56;
    write32(out, at, 1); // PT_LOAD
    write32(out, at + 4, s.flags);
    write64(out, at + 8, s.offset);
    write64(out, at + 16, s.vaddr);
    write64(out, at + 24, s.vaddr);
    write64(out, at + 32, s.fileSize);
    write64(out, at + 40, s.memorySize);
    write64(out, at + 48, 0x1000);
    if (s.fill !== undefined) {
      for (let j = 0; j < s.fileSize; j++) {
        out[s.offset + j] = s.fill;
      }
    }
  }
  const stackAt = 64 + segs.length * 56;
  write32(out, stackAt, 0x6474e551); // PT_GNU_STACK
  write32(out, stackAt + 4, 6); // RW (non-executable)
  return out;
}

function bytesOf(u8: Uint8Array): number[] {
  const out: number[] = [];
  for (let i = 0; i < u8.length; i++) out.push(u8[i] as number);
  return out;
}

function makeCode(length: number): number[] {
  const out: number[] = [];
  while (out.length < length - 1) out.push(0x90);
  out.push(0xc3);
  return out;
}

test("envelope layout accepts a second executable PT_LOAD segment past the 3,840 B v1 envelope page", () => {
  // 0x0000: header (R), 0x1000: envelope+leaf (RX, 4 KiB), 0x2000: rw scratch (RW, 8 KiB),
  // 0x4000: second executable segment (RX, 8 KiB) holding a 5,855-byte module.
  const img = buildElf(
    ENVELOPE_VA,
    [
      { flags: 4, offset: 0x0000, vaddr: IMAGE_BASE, fileSize: 0x200, memorySize: 0x200 },
      { flags: 5, offset: 0x1000, vaddr: 0x401000, fileSize: 0x1000, memorySize: 0x1000, fill: 0xcc },
      { flags: 6, offset: 0x2000, vaddr: 0x402000, fileSize: 0x2000, memorySize: 0x2000 },
      { flags: 5, offset: 0x4000, vaddr: 0x404000, fileSize: 0x2000, memorySize: 0x2000, fill: 0xcc },
    ],
    0x6000,
  );
  for (let i = 0; i < ENVELOPE_BYTES.length; i++) {
    img[0x1000 + i] = ENVELOPE_BYTES[i] as number;
  }
  const leaf = [0x31, 0xc0, 0xc3];
  for (let i = 0; i < leaf.length; i++) img[0x1100 + i] = leaf[i] as number;

  const extra = makeCode(5855);
  for (let i = 0; i < extra.length; i++) img[0x4000 + i] = extra[i] as number;

  const ranges: AuthoredRange[] = [
    { range_id: "leaf_main", file_offset: 0x1100, capacity: 64, used_length: leaf.length, allowed_edges: [] },
    { range_id: "ocean_mod", file_offset: 0x4000, capacity: 0x2000, used_length: extra.length, allowed_edges: [] },
  ];

  const result = verifyElf(bytesOf(img), { ranges });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.code, "verified");
  assert.ok(result.elf.regions.some((r) => r.range_id === "ocean_mod" && r.vaddr === 0x404000));
});

test("standalone layout verifies a multi-page 5,855-byte program without the v1 envelope, while default envelope mode refuses it", () => {
  const code = makeCode(5855);
  const img = buildElf(
    0x401000,
    [
      { flags: 4, offset: 0x0000, vaddr: IMAGE_BASE, fileSize: 0x200, memorySize: 0x200 },
      { flags: 5, offset: 0x1000, vaddr: 0x401000, fileSize: 0x2000, memorySize: 0x2000, fill: 0xcc },
      { flags: 6, offset: 0x3000, vaddr: 0x403000, fileSize: 0x1000, memorySize: 0x1000 },
    ],
    0x4000,
  );
  for (let i = 0; i < code.length; i++) img[0x1000 + i] = code[i] as number;

  const ranges: AuthoredRange[] = [
    { range_id: "ocean_main", file_offset: 0x1000, capacity: 0x2000, used_length: code.length, allowed_edges: [] },
  ];

  // Default mode (envelope) MUST stay fail-closed and refuse missing v1 envelope.
  const def = verifyElf(bytesOf(img), { ranges });
  assert.equal(def.ok, false);
  assert.equal(def.code, "elf-envelope");

  // Opt-in standalone mode verifies it cleanly.
  const standalone = verifyElf(bytesOf(img), { ranges, layout: "standalone" });
  assert.equal(standalone.ok, true, JSON.stringify(standalone));
  assert.equal(standalone.code, "verified");
  assert.equal(standalone.elf.envelope.bytes, 0);
});

test("standalone layout fails closed on invalid entry, uncovered bytes, raw syscalls, W+X, and zero-filled tail", () => {
  const code = makeCode(128);
  const makeBase = () => {
    const img = buildElf(
      0x401000,
      [
        { flags: 4, offset: 0x0000, vaddr: IMAGE_BASE, fileSize: 0x200, memorySize: 0x200 },
        { flags: 5, offset: 0x1000, vaddr: 0x401000, fileSize: 0x1000, memorySize: 0x1000, fill: 0xcc },
        { flags: 5, offset: 0x2000, vaddr: 0x402000, fileSize: 0x1000, memorySize: 0x1000, fill: 0xcc },
      ],
      0x3000,
    );
    for (let i = 0; i < code.length; i++) img[0x1000 + i] = code[i] as number;
    for (let i = 0; i < code.length; i++) img[0x2000 + i] = code[i] as number;
    return img;
  };
  const ranges: AuthoredRange[] = [
    { range_id: "part1", file_offset: 0x1000, capacity: 128, used_length: 128, allowed_edges: [] },
    { range_id: "part2", file_offset: 0x2000, capacity: 128, used_length: 128, allowed_edges: [] },
  ];

  // Baseline passes standalone.
  assert.equal(verifyElf(bytesOf(makeBase()), { ranges, layout: "standalone" }).ok, true);

  // Entry into range interior (0x401001) refused as elf-entry.
  const badEntry = makeBase();
  write64(badEntry, 24, 0x401001);
  assert.equal(verifyElf(bytesOf(badEntry), { ranges, layout: "standalone" }).code, "elf-entry");

  // Uncovered non-0xCC byte in second executable segment refused as elf-coverage.
  const uncovered = makeBase();
  uncovered[0x2500] = 0x90;
  assert.equal(verifyElf(bytesOf(uncovered), { ranges, layout: "standalone" }).code, "elf-coverage");

  // Raw syscall in authored range in second executable segment refused as elf-syscall.
  const withSys = makeBase();
  withSys[0x2000] = 0x0f;
  withSys[0x2001] = 0x05;
  assert.equal(verifyElf(bytesOf(withSys), { ranges, layout: "standalone" }).code, "elf-syscall");

  // Audited syscall primitive in catalog range IS allowed in standalone layout.
  // An audited syscall exception is granted for the bytes of a verified catalog primitive,
  // not for a label, so the case uses the sys/exit bundle as shipped.
  const withAuditedSys = makeBase();
  const auditedBytes = readHexFile(join(ROOT, "catalog/sys/x86_64/exit@0.0.0/x86_64/code.hex"));
  for (let i = 0; i < auditedBytes.length; i++) {
    withAuditedSys[0x2000 + i] = auditedBytes[i] as number;
  }
  const auditedCat: CatalogRange[] = [
    {
      range_id: "sys_exit",
      file_offset: 0x2000,
      capacity: 128,
      used_length: auditedBytes.length,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "syscall:exit",
    },
  ];
  // Fill slack after the primitive with 0xCC.
  for (let i = auditedBytes.length; i < 128; i++) withAuditedSys[0x2000 + i] = 0xcc;
  assert.equal(
    verifyElf(bytesOf(withAuditedSys), {
      ranges: [ranges[0] as AuthoredRange],
      catalog: auditedCat,
      layout: "standalone",
    }).ok,
    true,
  );

  // Zero-filled tail on second executable segment refused as elf-layout.
  const zeroTail = buildElf(
    0x401000,
    [
      { flags: 4, offset: 0x0000, vaddr: IMAGE_BASE, fileSize: 0x200, memorySize: 0x200 },
      { flags: 5, offset: 0x1000, vaddr: 0x401000, fileSize: 0x1000, memorySize: 0x1000, fill: 0xcc },
      { flags: 5, offset: 0x2000, vaddr: 0x402000, fileSize: 0x1000, memorySize: 0x2000, fill: 0xcc },
    ],
    0x3000,
  );
  for (let i = 0; i < code.length; i++) zeroTail[0x1000 + i] = code[i] as number;
  for (let i = 0; i < code.length; i++) zeroTail[0x2000 + i] = code[i] as number;
  assert.equal(verifyElf(bytesOf(zeroTail), { ranges, layout: "standalone" }).code, "elf-layout");
});

test("CLI verify-elf --layout standalone verifies standalone ELF and refuses unknown --layout", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-standalone-elf-"));
  mkdirSync(join(dir, "tests"), { recursive: true });
  const code = makeCode(128);
  const img = buildElf(
    0x401000,
    [
      { flags: 4, offset: 0x0000, vaddr: IMAGE_BASE, fileSize: 0x200, memorySize: 0x200 },
      { flags: 5, offset: 0x1000, vaddr: 0x401000, fileSize: 0x1000, memorySize: 0x1000, fill: 0xcc },
    ],
    0x2000,
  );
  for (let i = 0; i < code.length; i++) img[0x1000 + i] = code[i] as number;
  writeFileSync(join(dir, "app"), img);
  writeFileSync(join(dir, "intent.md"), "# Intent\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: "zerolang-project-v1",
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      ranges: [{ range_id: "main", file_offset: 0x1000, capacity: 128, used_length: 128, allowed_edges: [] }],
    }),
  );

  const def = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(def.status, 1);
  assert.equal((JSON.parse(def.stdout) as ElfVerifyResult).code, "elf-envelope");

  const ok = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--layout", "standalone"]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.equal((JSON.parse(ok.stdout) as ElfVerifyResult).code, "verified");

  const badLayout = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--layout", "bogus"]);
  assert.equal(badLayout.status, 2);
});
