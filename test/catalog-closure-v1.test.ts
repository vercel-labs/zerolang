import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CLOSURE_SCHEMA,
  MAX_CLOSURE_BYTES,
  MAX_CLOSURE_SLOT_CONTRACT_BYTES,
  MAX_CLOSURE_SLOT_HEX_BYTES,
  validateClosureManifest,
  verifyClosureBundle,
} from "../src/catalog/closure.ts";
import { parseJson } from "../src/catalog/json.ts";
import { computeBundleDigest, sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

function toHexLines(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
}

function makeX64Contract(
  id: string,
  bytes: readonly number[],
  stackBytes: number,
  stackAlign: 8 | 16,
  maxRet: number,
  roSha: string,
  maxIdx: number = 255,
): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(Buffer.from(bytes)),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "tbl",
          kind: "ptr",
          access: "read",
          regions: ["rodata"],
          span_bytes: { op: "const", value: 256 },
          align: 1,
          nullable: false,
          exact_rodata_digest: roSha,
        },
        {
          reg: "rsi",
          name: "idx",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: maxIdx,
        },
      ],
      returns: [
        { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: maxRet },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rsp", "rbp", "r12", "r13", "r14", "r15"],
      stack_bytes: stackBytes,
      stack_align: stackAlign,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function makeArm64Contract(
  id: string,
  bytes: readonly number[],
  stackBytes: number,
  maxRet: number,
  roSha: string,
  maxIdx: number = 255,
): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-func-arm64-v2",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(Buffer.from(bytes)),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "tbl",
          kind: "ptr",
          access: "read",
          regions: ["rodata"],
          span_bytes: { op: "const", value: 256 },
          align: 1,
          nullable: false,
          exact_rodata_digest: roSha,
        },
        {
          reg: "x1",
          name: "idx",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: maxIdx,
        },
      ],
      returns: [
        { reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: maxRet },
      ],
      clobbers: [
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
        "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        "x16", "x17", "flags",
      ],
      preserves: [
        "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
        "x26", "x27", "x28", "x29", "x30", "sp",
      ],
      stack_bytes: stackBytes,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function writeSealedClosureSet(
  dir: string,
  archDir: "x86_64" | "aarch64",
  id: string,
  target: "linux-x86_64" | "linux-aarch64",
  slots: readonly {
    slot_id: string;
    offset: number;
    capacity: number;
    bytes: readonly number[];
    contract: Record<string, unknown>;
    entry_offsets?: readonly number[];
  }[],
  edges: readonly { from: string; to: string }[],
): void {
  mkdirSync(join(dir, "src", archDir), { recursive: true });
  mkdirSync(join(dir, "contracts"), { recursive: true });

  const filesMap: Record<string, string> = {};
  const writeAndSeal = (rel: string, content: string): void => {
    const buf = Buffer.from(content, "utf8");
    writeFileSync(join(dir, rel), buf);
    filesMap[rel] = sha256Buffer(buf);
  };

  writeAndSeal("intent.md", `# Fixed-slot diamond closure (${target})\n`);

  const closureSlots: {
    slot_id: string;
    offset: number;
    capacity: number;
    code_hex: string;
    contract: string;
    entry_offsets: number[];
  }[] = [];

  for (const s of slots) {
    const hexRel = `src/${archDir}/${s.slot_id}.hex`;
    const conRel = `contracts/${s.slot_id}.json`;
    writeAndSeal(hexRel, toHexLines(s.bytes));
    writeAndSeal(conRel, JSON.stringify(s.contract, null, 2) + "\n");
    closureSlots.push({
      slot_id: s.slot_id,
      offset: s.offset,
      capacity: s.capacity,
      code_hex: hexRel,
      contract: conRel,
      entry_offsets: s.entry_offsets ? [...s.entry_offsets] : [0],
    });
  }

  const closureObj = {
    schema: CLOSURE_SCHEMA,
    id,
    version: "0.0.0",
    target,
    base_va: 0x401000,
    total_bytes: 0x400,
    slots: closureSlots,
    edges,
  };
  writeAndSeal("closure.json", JSON.stringify(closureObj, null, 2) + "\n");

  const entries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
  writeFileSync(
    join(dir, "manifest.json"),
    JSON.stringify(
      {
        schema: "zerolang-manifest-v2",
        kind: "set",
        id,
        version: "0.0.0",
        files: filesMap,
        bundle_digest: computeBundleDigest(entries, "set"),
      },
      null,
      2,
    ) + "\n",
    "utf8",
  );
}

test("validateClosureManifest enforces strict DAG acyclicity and slot disjointness", () => {
  const baseObj = {
    schema: CLOSURE_SCHEMA,
    id: "demo/dag",
    version: "0.0.0",
    target: "linux-x86_64",
    base_va: 0x401000,
    total_bytes: 512,
    slots: [
      { slot_id: "a", offset: 0, capacity: 256, code_hex: "src/x86_64/a.hex", contract: "contracts/a.json", entry_offsets: [0] },
      { slot_id: "b", offset: 256, capacity: 256, code_hex: "src/x86_64/b.hex", contract: "contracts/b.json", entry_offsets: [0] },
    ],
    edges: [{ from: "a", to: "b" }],
  };
  const ok = parseJson(JSON.stringify(baseObj));
  assert.equal(ok.ok && validateClosureManifest(ok.value).ok, true);

  // Negative 1: cycle a -> b -> a MUST fail closed with closure-cycle.
  const cyc = parseJson(JSON.stringify({ ...baseObj, edges: [{ from: "a", to: "b" }, { from: "b", to: "a" }] }));
  assert.equal(cyc.ok, true);
  if (cyc.ok) {
    const r = validateClosureManifest(cyc.value);
    assert.equal(r.ok, false);
    if (!r.ok) assert.ok(r.errors.some((e) => e.message.includes("closure-cycle")));
  }

  // Negative 2: overlapping slots MUST fail closed.
  const overlap = parseJson(
    JSON.stringify({
      ...baseObj,
      slots: [
        { slot_id: "a", offset: 0, capacity: 256, code_hex: "src/x86_64/a.hex", contract: "contracts/a.json", entry_offsets: [0] },
        { slot_id: "b", offset: 128, capacity: 256, code_hex: "src/x86_64/b.hex", contract: "contracts/b.json", entry_offsets: [0] },
      ],
    }),
  );
  assert.equal(overlap.ok && !validateClosureManifest(overlap.value).ok, true);
});

test("Native Diamond Milestone: hand-authored 4-slot fixed-slot diamond closures verify on both x86-64 and AArch64 and fail closed on undeclared/interior/precondition violations", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-closure-diamond-"));
  const roSha = "sha256:" + "d".repeat(64);
  try {
    // -------------------------------------------------------------------------
    // 1. Hand-authored x86-64 4-slot diamond: top -> {left, right} -> leaf(rodata)
    //    Slots: top@0x000, left@0x100, right@0x200, leaf@0x300 (cap 0x100 each)
    // -------------------------------------------------------------------------
    // leaf @ 0x300: movzx eax, byte ptr [rdi + rsi]; ret
    const x64Leaf = [0x0f, 0xb6, 0x04, 0x37, 0xc3];

    // left @ 0x100: call leaf (+0x200); add rax, 1; ret
    //   0x00: e8 fb 01 00 00  (next=0x05, target=0x200 -> rel32 = 0x1fb)
    //   0x05: 48 83 c0 01     (add rax, 1)
    //   0x09: c3              (ret)
    const x64Left = [0xe8, 0xfb, 0x01, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x01, 0xc3];

    // right @ 0x200: call leaf (+0x100); add rax, rax; ret
    //   0x00: e8 fb 00 00 00  (next=0x05, target=0x100 -> rel32 = 0x0fb)
    //   0x05: 48 01 c0        (add rax, rax)
    //   0x08: c3              (ret)
    const x64Right = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0x48, 0x01, 0xc0, 0xc3];

    // top @ 0x000: save rbx, r12, r13 (24 B + 8 B ret = 32 B -> 16-byte aligned!)
    //   0x00: 53              push rbx
    //   0x01: 41 54           push r12
    //   0x03: 41 55           push r13
    //   0x05: 48 89 fb        mov rbx, rdi     (save rodata ptr)
    //   0x08: 49 89 f4        mov r12, rsi     (save idx)
    //   0x0b: e8 f0 00 00 00  call left@0x100  (next=0x10, rel32=0x100-0x10=0xf0)
    //   0x10: 49 89 c5        mov r13, rax     (save left result)
    //   0x13: 48 89 df        mov rdi, rbx     (restore rodata ptr)
    //   0x16: 4c 89 e6        mov rsi, r12     (restore idx)
    //   0x19: e8 e2 01 00 00  call right@0x200 (next=0x1e, rel32=0x200-0x1e=0x1e2)
    //   0x1e: 4c 01 e8        add rax, r13     (left + right)
    //   0x21: 41 5d           pop r13
    //   0x23: 41 5c           pop r12
    //   0x25: 5b              pop rbx
    //   0x26: c3              ret
    const x64Top = [
      0x53,
      0x41, 0x54,
      0x41, 0x55,
      0x48, 0x89, 0xfb,
      0x49, 0x89, 0xf4,
      0xe8, 0xf0, 0x00, 0x00, 0x00,
      0x49, 0x89, 0xc5,
      0x48, 0x89, 0xdf,
      0x4c, 0x89, 0xe6,
      0xe8, 0xe2, 0x01, 0x00, 0x00,
      0x4c, 0x01, 0xe8,
      0x41, 0x5d,
      0x41, 0x5c,
      0x5b,
      0xc3,
    ];

    const x64Dir = join(tmp, "x64_diamond@0.0.0");
    writeSealedClosureSet(
      x64Dir,
      "x86_64",
      "demo/x64_diamond",
      "linux-x86_64",
      [
        { slot_id: "top", offset: 0x000, capacity: 0x100, bytes: x64Top, contract: makeX64Contract("demo/top", x64Top, 40, 8, 1024, roSha) },
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64Left, contract: makeX64Contract("demo/left", x64Left, 8, 8, 256, roSha) },
        { slot_id: "right", offset: 0x200, capacity: 0x100, bytes: x64Right, contract: makeX64Contract("demo/right", x64Right, 8, 8, 510, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64Leaf, contract: makeX64Contract("demo/leaf", x64Leaf, 0, 8, 255, roSha) },
      ],
      [
        { from: "top", to: "left" },
        { from: "top", to: "right" },
        { from: "left", to: "leaf" },
        { from: "right", to: "leaf" },
      ],
    );

    const x64Res = verifyClosureBundle(x64Dir);
    assert.equal(x64Res.ok, true, x64Res.ok ? "" : x64Res.message);
    if (x64Res.ok) {
      assert.equal(x64Res.slots_verified, 4);
      assert.equal(x64Res.edges_verified, 4);
      assert.equal(x64Res.decoded_call_sites, 4);
    }

    // -------------------------------------------------------------------------
    // 2. Hand-authored AArch64 4-slot diamond: top -> {left, right} -> leaf(rodata)
    //    Slots: top@0x000, left@0x100, right@0x200, leaf@0x300 (cap 0x100 each)
    // -------------------------------------------------------------------------
    // leaf @ 0x300: ldrb w0, [x0, x1]; and w0, w0, #0xff; ret
    const armLeaf = [0x00, 0x68, 0x61, 0x38, 0x00, 0x1c, 0x00, 0x12, 0xc0, 0x03, 0x5f, 0xd6];

    // left @ 0x100:
    //   0x00: stp x29, x30, [sp, #-16]! -> fd 7b bf a9
    //   0x04: bl +0x1fc (to 0x300; imm26 = 0x1fc/4 = 0x7f) -> 7f 00 00 94
    //   0x08: add x0, x0, #1 -> 00 04 00 91
    //   0x0c: ldp x29, x30, [sp], #16 -> fd 7b c1 a8
    //   0x10: ret -> c0 03 5f d6
    const armLeft = [
      0xfd, 0x7b, 0xbf, 0xa9,
      0x7f, 0x00, 0x00, 0x94,
      0x00, 0x04, 0x00, 0x91,
      0xfd, 0x7b, 0xc1, 0xa8,
      0xc0, 0x03, 0x5f, 0xd6,
    ];

    // right @ 0x200:
    //   0x00: stp x29, x30, [sp, #-16]! -> fd 7b bf a9
    //   0x04: bl +0xfc (to 0x300; imm26 = 0xfc/4 = 0x3f) -> 3f 00 00 94
    //   0x08: add x0, x0, x0 -> 00 00 00 8b
    //   0x0c: ldp x29, x30, [sp], #16 -> fd 7b c1 a8
    //   0x10: ret -> c0 03 5f d6
    const armRight = [
      0xfd, 0x7b, 0xbf, 0xa9,
      0x3f, 0x00, 0x00, 0x94,
      0x00, 0x00, 0x00, 0x8b,
      0xfd, 0x7b, 0xc1, 0xa8,
      0xc0, 0x03, 0x5f, 0xd6,
    ];

    // top @ 0x000:
    //   0x00: stp x29, x30, [sp, #-48]! -> fd 7b bd a9
    //   0x04: stp x19, x20, [sp, #16]   -> f3 53 01 a9
    //   0x08: str x21, [sp, #32]        -> f5 13 00 f9
    //   0x0c: mov x19, x0               -> f3 03 00 aa
    //   0x10: mov x20, x1               -> f4 03 01 aa
    //   0x14: bl +0xec (to 0x100; imm26 = 0xec/4 = 0x3b) -> 3b 00 00 94
    //   0x18: mov x21, x0               -> f5 03 00 aa
    //   0x1c: mov x0, x19               -> e0 03 13 aa
    //   0x20: mov x1, x20               -> e1 03 14 aa
    //   0x24: bl +0x1dc (to 0x200; imm26 = 0x1dc/4 = 0x77) -> 77 00 00 94
    //   0x28: add x0, x0, x21           -> 00 00 15 8b
    //   0x2c: ldr x21, [sp, #32]        -> f5 13 40 f9
    //   0x30: ldp x19, x20, [sp, #16]   -> f3 53 41 a9
    //   0x34: ldp x29, x30, [sp], #48   -> fd 7b c3 a8
    //   0x38: ret                       -> c0 03 5f d6
    const armTop = [
      0xfd, 0x7b, 0xbd, 0xa9,
      0xf3, 0x53, 0x01, 0xa9,
      0xf5, 0x13, 0x00, 0xf9,
      0xf3, 0x03, 0x00, 0xaa,
      0xf4, 0x03, 0x01, 0xaa,
      0x3b, 0x00, 0x00, 0x94,
      0xf5, 0x03, 0x00, 0xaa,
      0xe0, 0x03, 0x13, 0xaa,
      0xe1, 0x03, 0x14, 0xaa,
      0x77, 0x00, 0x00, 0x94,
      0x00, 0x00, 0x15, 0x8b,
      0xf5, 0x13, 0x40, 0xf9,
      0xf3, 0x53, 0x41, 0xa9,
      0xfd, 0x7b, 0xc3, 0xa8,
      0xc0, 0x03, 0x5f, 0xd6,
    ];

    const armDir = join(tmp, "arm64_diamond@0.0.0");
    writeSealedClosureSet(
      armDir,
      "aarch64",
      "demo/arm64_diamond",
      "linux-aarch64",
      [
        { slot_id: "top", offset: 0x000, capacity: 0x100, bytes: armTop, contract: makeArm64Contract("demo/top", armTop, 64, 1024, roSha) },
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: armLeft, contract: makeArm64Contract("demo/left", armLeft, 16, 256, roSha) },
        { slot_id: "right", offset: 0x200, capacity: 0x100, bytes: armRight, contract: makeArm64Contract("demo/right", armRight, 16, 510, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: armLeaf, contract: makeArm64Contract("demo/leaf", armLeaf, 0, 255, roSha) },
      ],
      [
        { from: "top", to: "left" },
        { from: "top", to: "right" },
        { from: "left", to: "leaf" },
        { from: "right", to: "leaf" },
      ],
    );

    const armRes = verifyClosureBundle(armDir);
    assert.equal(armRes.ok, true, armRes.ok ? "" : armRes.message);
    if (armRes.ok) {
      assert.equal(armRes.slots_verified, 4);
      assert.equal(armRes.edges_verified, 4);
      assert.equal(armRes.decoded_call_sites, 4);
    }

    // -------------------------------------------------------------------------
    // 3. Negative Controls
    // -------------------------------------------------------------------------
    // Neg A: undeclared edge (`right -> leaf` omitted from `edges`) -> MUST fail closed (`closure-undeclared-edge`).
    const undeclDir = join(tmp, "neg_undeclared@0.0.0");
    writeSealedClosureSet(
      undeclDir,
      "x86_64",
      "demo/neg_undeclared",
      "linux-x86_64",
      [
        { slot_id: "top", offset: 0x000, capacity: 0x100, bytes: x64Top, contract: makeX64Contract("demo/top", x64Top, 40, 8, 1024, roSha) },
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64Left, contract: makeX64Contract("demo/left", x64Left, 8, 8, 256, roSha) },
        { slot_id: "right", offset: 0x200, capacity: 0x100, bytes: x64Right, contract: makeX64Contract("demo/right", x64Right, 8, 8, 510, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64Leaf, contract: makeX64Contract("demo/leaf", x64Leaf, 0, 8, 255, roSha) },
      ],
      [
        { from: "top", to: "left" },
        { from: "top", to: "right" },
        { from: "left", to: "leaf" },
      ],
    );
    const undeclRes = verifyClosureBundle(undeclDir);
    assert.equal(undeclRes.ok, false);
    if (!undeclRes.ok) assert.equal(undeclRes.code, "closure-undeclared-edge");

    // Neg B: interior call target (`left` aims 1 byte into `leaf`, rel32 = 0x1fc) -> MUST fail closed (`entry-into-interior`).
    const x64LeftInterior = [0xe8, 0xfc, 0x01, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x01, 0xc3];
    const interiorDir = join(tmp, "neg_interior@0.0.0");
    writeSealedClosureSet(
      interiorDir,
      "x86_64",
      "demo/neg_interior",
      "linux-x86_64",
      [
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64LeftInterior, contract: makeX64Contract("demo/left", x64LeftInterior, 8, 8, 256, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64Leaf, contract: makeX64Contract("demo/leaf", x64Leaf, 0, 8, 255, roSha) },
      ],
      [{ from: "left", to: "leaf" }],
    );
    const intRes = verifyClosureBundle(interiorDir);
    assert.equal(intRes.ok, false);
    if (!intRes.ok) assert.equal(intRes.code, "entry-into-interior");

    // Neg C: compositional precondition violation (`left` accepts idx <= 255, `leaf` only accepts idx <= 127) -> MUST refuse!
    const precondDir = join(tmp, "neg_precond@0.0.0");
    writeSealedClosureSet(
      precondDir,
      "x86_64",
      "demo/neg_precond",
      "linux-x86_64",
      [
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64Left, contract: makeX64Contract("demo/left", x64Left, 8, 8, 256, roSha, 255) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64Leaf, contract: makeX64Contract("demo/leaf", x64Leaf, 0, 8, 255, roSha, 127) },
      ],
      [{ from: "left", to: "leaf" }],
    );
    const preRes = verifyClosureBundle(precondDir);
    assert.equal(preRes.ok, false);
    if (!preRes.ok) assert.equal(preRes.code, "contract-precondition-failed");

    // Neg D: unsealed closure.json on disk fails validateBundleDir.
    const unsealedDir = join(tmp, "neg_unsealed@0.0.0");
    mkdirSync(join(unsealedDir, "src/x86_64"), { recursive: true });
    writeFileSync(join(unsealedDir, "intent.md"), "# unsealed\n", "utf8");
    writeFileSync(join(unsealedDir, "src/x86_64/a.hex"), "31 c0 c3\n", "utf8");
    writeFileSync(join(unsealedDir, "closure.json"), "{}\n", "utf8");
    const uFiles: Record<string, string> = {
      "intent.md": sha256Buffer(Buffer.from("# unsealed\n", "utf8")),
      "src/x86_64/a.hex": sha256Buffer(Buffer.from("31 c0 c3\n", "utf8")),
    };
    writeFileSync(
      join(unsealedDir, "manifest.json"),
      JSON.stringify(
        {
          schema: "zerolang-manifest-v2",
          kind: "set",
          id: "demo/neg_unsealed",
          version: "0.0.0",
          files: uFiles,
          bundle_digest: computeBundleDigest(Object.entries(uFiles).map(([path, sha256]) => ({ path, sha256 })), "set"),
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    assert.equal(validateBundleDir(unsealedDir).ok, false);

    // Neg E: alternate non-zero entry_offsets ([0, 1]) MUST fail closed (cannot skip offset-0 setup).
    const altEntryDir = join(tmp, "neg_alt_entry@0.0.0");
    // leaf with nop (0x90) at offset 0 and real body at offset 1; left calls leaf+1
    const x64LeafAlt = [0x90, ...x64Leaf];
    const x64LeafAltContract = {
      ...makeX64Contract("demo/leaf_alt", x64LeafAlt, 0, 8, 255, roSha),
      allowed_entry_offsets: [0, 1],
    };
    const x64LeftToAlt = [0xe8, 0xfc, 0x01, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x01, 0xc3];
    writeSealedClosureSet(
      altEntryDir,
      "x86_64",
      "demo/neg_alt_entry",
      "linux-x86_64",
      [
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64LeftToAlt, contract: makeX64Contract("demo/left", x64LeftToAlt, 8, 8, 256, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64LeafAlt, contract: x64LeafAltContract, entry_offsets: [0, 1] },
      ],
      [{ from: "left", to: "leaf" }],
    );
    assert.equal(verifyClosureBundle(altEntryDir).ok, false, "non-zero alternate entry_offsets must fail closed");

    // Neg F: unbound slot contract.rodata (fabricating a 64 KiB constant segment) MUST fail closed.
    const fakeRodataDir = join(tmp, "neg_fake_rodata@0.0.0");
    const fakeRodataContract = {
      ...makeX64Contract("demo/leaf_ro", x64Leaf, 0, 8, 255, roSha),
      rodata: { sha256: roSha, bytes: 65536, align: 16 },
    };
    writeSealedClosureSet(
      fakeRodataDir,
      "x86_64",
      "demo/neg_fake_rodata",
      "linux-x86_64",
      [
        { slot_id: "leaf", offset: 0x000, capacity: 0x100, bytes: x64Leaf, contract: fakeRodataContract },
      ],
      [],
    );
    const fakeRoRes = verifyClosureBundle(fakeRodataDir);
    assert.equal(fakeRoRes.ok, false, "unbound slot contract.rodata must fail closed");

    // Neg G: understated abi.stack_bytes (`top` uses 40 B incl. callees, declares only 8 B) MUST fail closed.
    const underStackDir = join(tmp, "neg_under_stack@0.0.0");
    writeSealedClosureSet(
      underStackDir,
      "x86_64",
      "demo/neg_under_stack",
      "linux-x86_64",
      [
        { slot_id: "top", offset: 0x000, capacity: 0x100, bytes: x64Top, contract: makeX64Contract("demo/top", x64Top, 8, 8, 1024, roSha) },
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64Left, contract: makeX64Contract("demo/left", x64Left, 8, 8, 256, roSha) },
        { slot_id: "right", offset: 0x200, capacity: 0x100, bytes: x64Right, contract: makeX64Contract("demo/right", x64Right, 8, 8, 510, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64Leaf, contract: makeX64Contract("demo/leaf", x64Leaf, 0, 8, 255, roSha) },
      ],
      [
        { from: "top", to: "left" },
        { from: "top", to: "right" },
        { from: "left", to: "leaf" },
        { from: "right", to: "leaf" },
      ],
    );
    const underStackRes = verifyClosureBundle(underStackDir);
    assert.equal(underStackRes.ok, false, "understated abi.stack_bytes must fail closed");

    // Neg H: undeclared cross-slot tail jump (`jmp rel32` from `left`@0x100 to `right`@0x200)
    // MUST be treated as a call-graph edge and refused with `closure-undeclared-edge`!
    // `jmp +0x100`: `e9 fb 00 00 00` (next=0x05, target=0x100 -> rel32 = 0x0fb)
    const x64TailJmp = [0xe9, 0xfb, 0x00, 0x00, 0x00];
    const tailJmpDir = join(tmp, "neg_tail_jmp@0.0.0");
    writeSealedClosureSet(
      tailJmpDir,
      "x86_64",
      "demo/neg_tail_jmp",
      "linux-x86_64",
      [
        { slot_id: "left", offset: 0x100, capacity: 0x100, bytes: x64TailJmp, contract: makeX64Contract("demo/left", x64TailJmp, 8, 8, 510, roSha) },
        { slot_id: "right", offset: 0x200, capacity: 0x100, bytes: x64Right, contract: makeX64Contract("demo/right", x64Right, 8, 8, 510, roSha) },
        { slot_id: "leaf", offset: 0x300, capacity: 0x100, bytes: x64Leaf, contract: makeX64Contract("demo/leaf", x64Leaf, 0, 8, 255, roSha) },
      ],
      [
        { from: "right", to: "leaf" },
      ],
    );
    const tailJmpRes = verifyClosureBundle(tailJmpDir);
    assert.equal(tailJmpRes.ok, false, "undeclared cross-slot tail jump must fail closed");
    if (!tailJmpRes.ok) assert.equal(tailJmpRes.code, "closure-undeclared-edge");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("validateClosureManifest stops before graph walk on oversized/undeclared edge chains and runs cycle check iteratively", () => {
  // Oversized 20,000-edge chain of undeclared nodes must fail cleanly without blowing the call stack.
  const hugeEdges: { from: string; to: string }[] = [{ from: "s0", to: "u0" }];
  for (let i = 0; i < 19999; i++) {
    hugeEdges.push({ from: `u${String(i)}`, to: `u${String(i + 1)}` });
  }
  const hugeRaw = parseJson(
    JSON.stringify({
      schema: CLOSURE_SCHEMA,
      id: "demo/huge_edges",
      version: "0.0.0",
      target: "linux-x86_64",
      base_va: 0x401000,
      total_bytes: 0x100,
      slots: [
        { slot_id: "s0", offset: 0, capacity: 0x100, code_hex: "src/x86_64/s0.hex", contract: "contracts/s0.json", entry_offsets: [0] },
      ],
      edges: hugeEdges,
    }),
  );
  assert.equal(hugeRaw.ok, true);
  if (hugeRaw.ok) {
    const res = validateClosureManifest(hugeRaw.value);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.errors.some((e) => e.path === "edges" && e.message.includes("exceeds maximum")), true);
    }
  }

  // Full 64-slot linear DAG passes iterative DFS, and adding a back-edge s63 -> s0 fails with closure-cycle.
  const slots64 = Array.from({ length: 64 }, (_, i) => ({
    slot_id: `s${String(i)}`,
    offset: i * 0x40,
    capacity: 0x40,
    code_hex: `src/x86_64/s${String(i)}.hex`,
    contract: `contracts/s${String(i)}.json`,
    entry_offsets: [0],
  }));
  const chain64 = Array.from({ length: 63 }, (_, i) => ({ from: `s${String(i)}`, to: `s${String(i + 1)}` }));
  const dagRaw = parseJson(
    JSON.stringify({
      schema: CLOSURE_SCHEMA,
      id: "demo/chain64",
      version: "0.0.0",
      target: "linux-x86_64",
      base_va: 0x401000,
      total_bytes: 64 * 0x40,
      slots: slots64,
      edges: chain64,
    }),
  );
  assert.equal(dagRaw.ok, true);
  if (dagRaw.ok) {
    const dagRes = validateClosureManifest(dagRaw.value);
    assert.equal(dagRes.ok, true, dagRes.ok ? "" : JSON.stringify(dagRes.errors));
  }
  const cycRaw = parseJson(
    JSON.stringify({
      schema: CLOSURE_SCHEMA,
      id: "demo/chain64_cycle",
      version: "0.0.0",
      target: "linux-x86_64",
      base_va: 0x401000,
      total_bytes: 64 * 0x40,
      slots: slots64,
      edges: [...chain64, { from: "s63", to: "s0" }],
    }),
  );
  assert.equal(cycRaw.ok, true);
  if (cycRaw.ok) {
    const cycRes = validateClosureManifest(cycRaw.value);
    assert.equal(cycRes.ok, false);
    if (!cycRes.ok) {
      assert.equal(cycRes.errors.some((e) => e.message.includes("closure-cycle")), true);
    }
  }

  // Oversized slots array (5,000 entries) stops immediately without walking or sorting slots.
  const hugeSlots: Record<string, unknown>[] = [];
  for (let i = 0; i < 5000; i++) {
    hugeSlots.push({
      slot_id: `s${String(i)}`,
      offset: i * 16,
      capacity: 16,
      code_hex: `src/x86_64/s${String(i)}.hex`,
      contract: `contracts/s${String(i)}.json`,
      entry_offsets: [0],
    });
  }
  const hugeSlotsRaw = parseJson(
    JSON.stringify({
      schema: CLOSURE_SCHEMA,
      id: "demo/huge_slots",
      version: "0.0.0",
      target: "linux-x86_64",
      base_va: 0x401000,
      total_bytes: 0x1000,
      slots: hugeSlots,
      edges: [],
    }),
  );
  assert.equal(hugeSlotsRaw.ok, true);
  if (hugeSlotsRaw.ok) {
    const hugeSlotsRes = validateClosureManifest(hugeSlotsRaw.value);
    assert.equal(hugeSlotsRes.ok, false);
    if (!hugeSlotsRes.ok) {
      assert.equal(hugeSlotsRes.errors.length, 1);
      assert.match(hugeSlotsRes.errors[0]!.message, /exceeds maximum/);
    }
  }

  // Canonical user-space VA range overflow (`base_va + total_bytes > 0x7fffffff_f000`) fails closed.
  const vaOverflowRaw = parseJson(
    JSON.stringify({
      schema: CLOSURE_SCHEMA,
      id: "demo/va_overflow",
      version: "0.0.0",
      target: "linux-x86_64",
      base_va: 0x7fffffff_0000,
      total_bytes: 0x40000,
      slots: [
        {
          slot_id: "s0",
          offset: 0,
          capacity: 16,
          code_hex: "src/x86_64/s0.hex",
          contract: "contracts/s0.json",
          entry_offsets: [0],
        },
      ],
      edges: [],
    }),
  );
  assert.equal(vaOverflowRaw.ok, true);
  if (vaOverflowRaw.ok) {
    const vaRes = validateClosureManifest(vaOverflowRaw.value);
    assert.equal(vaRes.ok, false);
    if (!vaRes.ok) {
      assert.equal(vaRes.errors.some((e) => e.message.includes("canonical user-space")), true);
    }
  }
});

test("closure validation caps closure.json/slot files in both validateBundleDir and verifyClosureBundle and rejects symlinked bundle roots", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-closure-hardening-"));
  const roSha = "sha256:" + "d".repeat(64);
  const writeSealedFiles = (
    dir: string,
    id: string,
    version: string,
    files: Record<string, string>,
  ): void => {
    mkdirSync(dir, { recursive: true });
    const filesMap: Record<string, string> = {};
    for (const [rel, text] of Object.entries(files)) {
      const full = join(dir, rel);
      mkdirSync(join(full, ".."), { recursive: true });
      const buf = Buffer.from(text, "utf8");
      writeFileSync(full, buf);
      filesMap[rel] = sha256Buffer(buf);
    }
    const entries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
    writeFileSync(
      join(dir, "manifest.json"),
      JSON.stringify(
        {
          schema: "zerolang-manifest-v2",
          kind: "set",
          id,
          version,
          files: filesMap,
          bundle_digest: computeBundleDigest(entries, "set"),
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
  };
  try {
    const leafBytes = [0x0f, 0xb6, 0x04, 0x37, 0xc3];
    const leafContract = makeX64Contract("demo/s0", leafBytes, 0, 8, 255, roSha);
    const closureObj = {
      schema: CLOSURE_SCHEMA,
      id: "demo/hardening",
      version: "0.0.0",
      target: "linux-x86_64",
      base_va: 0x401000,
      total_bytes: 0x100,
      slots: [
        {
          slot_id: "s0",
          offset: 0,
          capacity: 0x100,
          code_hex: "src/x86_64/s0.hex",
          contract: "contracts/s0.json",
          entry_offsets: [0],
        },
      ],
      edges: [],
    };

    // 1. Oversized closure.json (> MAX_CLOSURE_BYTES) fails in validateBundleDir without a bogus "not sealed" error.
    const bigClDir = join(tmp, "big-closure");
    writeSealedFiles(bigClDir, "demo/hardening", "0.0.0", {
      "intent.md": "# demo\n",
      "closure.json": " ".repeat(MAX_CLOSURE_BYTES + 128) + JSON.stringify(closureObj),
      "src/x86_64/s0.hex": toHexLines(leafBytes),
      "contracts/s0.json": JSON.stringify(leafContract),
    });
    const bigClVal = validateBundleDir(bigClDir);
    assert.equal(bigClVal.ok, false);
    assert.equal(bigClVal.errors.some((e) => e.message.includes("exceeds") && e.path === "files.closure.json"), true);
    assert.equal(bigClVal.errors.some((e) => e.message.includes("not sealed")), false);

    // 2. Oversized slot.contract (> MAX_CLOSURE_SLOT_CONTRACT_BYTES) fails closed before JSON parsing.
    const bigContractDir = join(tmp, "big-contract");
    writeSealedFiles(bigContractDir, "demo/hardening", "0.0.0", {
      "intent.md": "# demo\n",
      "closure.json": JSON.stringify(closureObj),
      "src/x86_64/s0.hex": toHexLines(leafBytes),
      "contracts/s0.json": " ".repeat(MAX_CLOSURE_SLOT_CONTRACT_BYTES + 128) + JSON.stringify(leafContract),
    });
    const bigContractRes = verifyClosureBundle(bigContractDir);
    assert.equal(bigContractRes.ok, false);
    if (!bigContractRes.ok) {
      assert.equal(bigContractRes.code, "contract-invalid");
      assert.match(bigContractRes.message, /exceeds/);
    }

    // 3. Oversized slot.code_hex (> MAX_CLOSURE_SLOT_HEX_BYTES) fails closed before hex parsing.
    const bigHexDir = join(tmp, "big-hex");
    writeSealedFiles(bigHexDir, "demo/hardening", "0.0.0", {
      "intent.md": "# demo\n",
      "closure.json": JSON.stringify(closureObj),
      "src/x86_64/s0.hex": " ".repeat(MAX_CLOSURE_SLOT_HEX_BYTES + 128) + toHexLines(leafBytes),
      "contracts/s0.json": JSON.stringify(leafContract),
    });
    const bigHexRes = verifyClosureBundle(bigHexDir);
    assert.equal(bigHexRes.ok, false);
    if (!bigHexRes.ok) {
      assert.equal(bigHexRes.code, "hex-invalid");
      assert.match(bigHexRes.message, /exceeds/);
    }

    // 4. Valid bundle passes via direct path and via symlinked ancestor dir, but symlinked bundle root is refused.
    const realParent = join(tmp, "real-parent");
    const goodDir = join(realParent, "good");
    writeSealedFiles(goodDir, "demo/hardening", "0.0.0", {
      "intent.md": "# demo\n",
      "closure.json": JSON.stringify(closureObj),
      "src/x86_64/s0.hex": toHexLines(leafBytes),
      "contracts/s0.json": JSON.stringify(leafContract),
    });
    const parentSym = join(tmp, "parent-sym");
    symlinkSync(realParent, parentSym);
    const viaAncestorRes = verifyClosureBundle(join(parentSym, "good"));
    assert.equal(viaAncestorRes.ok, true, JSON.stringify(viaAncestorRes));

    const rootSym = join(tmp, "root-sym");
    symlinkSync(goodDir, rootSym);
    const rootSymRes = verifyClosureBundle(rootSym);
    assert.equal(rootSymRes.ok, false);
    if (!rootSymRes.ok) {
      assert.equal(rootSymRes.code, "bundle-invalid");
      assert.match(rootSymRes.message, /non-symlink directory/);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("closure verifier enforces width-clamped integer param bounds at call sites (rejects passing 300 to u8-proved callee)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-closure-narrow-int-"));
  const writeBundle = (
    dir: string,
    id: string,
    callerBytes: readonly number[],
    calleeBytes: readonly number[],
    callerContract: Record<string, unknown>,
    calleeContract: Record<string, unknown>,
  ): void => {
    mkdirSync(join(dir, "src", "x86_64"), { recursive: true });
    mkdirSync(join(dir, "contracts"), { recursive: true });
    const files: Record<string, string> = {
      "intent.md": "# narrow-int regression\n",
      "closure.json": JSON.stringify({
        schema: CLOSURE_SCHEMA,
        id,
        version: "0.0.0",
        target: "linux-x86_64",
        base_va: 0x401000,
        total_bytes: 0x200,
        slots: [
          { slot_id: "caller", offset: 0x000, capacity: 0x100, code_hex: "src/x86_64/caller.hex", contract: "contracts/caller.json", entry_offsets: [0] },
          { slot_id: "callee", offset: 0x100, capacity: 0x100, code_hex: "src/x86_64/callee.hex", contract: "contracts/callee.json", entry_offsets: [0] },
        ],
        edges: [{ from: "caller", to: "callee" }],
      }),
      "src/x86_64/caller.hex": toHexLines(callerBytes),
      "src/x86_64/callee.hex": toHexLines(calleeBytes),
      "contracts/caller.json": JSON.stringify(callerContract),
      "contracts/callee.json": JSON.stringify(calleeContract),
    };
    const filesMap: Record<string, string> = {};
    for (const [rel, text] of Object.entries(files)) {
      const buf = Buffer.from(text, "utf8");
      writeFileSync(join(dir, rel), buf);
      filesMap[rel] = sha256Buffer(buf);
    }
    const entries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
    writeFileSync(
      join(dir, "manifest.json"),
      JSON.stringify({
        schema: "zerolang-manifest-v2",
        kind: "set",
        id,
        version: "0.0.0",
        files: filesMap,
        bundle_digest: computeBundleDigest(entries, "set"),
      }),
    );
  };

  const makeNarrowContract = (
    id: string,
    bytes: readonly number[],
    spanBytes: number,
    idxWidth: 8 | 16 | 32 | 64,
    idxMin: number,
    idxMax: number,
    stackBytes: number,
  ): Record<string, unknown> => ({
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(Buffer.from(bytes)),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["rodata", "scratch"], span_bytes: { op: "const", value: spanBytes }, align: 1, nullable: false },
        { reg: "rsi", name: "idx", kind: "int", width: idxWidth, signed: false, min: idxMin, max: idxMax },
      ],
      returns: [{ reg: "rax", name: "val", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: stackBytes,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });

  // movzx eax, byte ptr [rdi + rsi]; ret
  const calleeBytes = [0x0f, 0xb6, 0x04, 0x37, 0xc3];
  const movEsiCallCallee = (imm32: number): number[] => [
    0xbe,
    imm32 & 0xff,
    (imm32 >>> 8) & 0xff,
    (imm32 >>> 16) & 0xff,
    (imm32 >>> 24) & 0xff,
    0xe8, 0xf6, 0x00, 0x00, 0x00,
    0xc3,
  ];

  try {
    // 1. Negative: u8 callee declares max: 500 (proved under clamped [0, 255] on a 256 B buffer),
    //    caller passes 300 -> MUST fail closed with contract-precondition-failed!
    const caller300 = movEsiCallCallee(300);
    const badU8Dir = join(tmp, "bad-u8-300");
    writeBundle(
      badU8Dir,
      "demo/bad_u8",
      caller300,
      calleeBytes,
      makeNarrowContract("demo/caller", caller300, 256, 64, 0, 500, 16),
      makeNarrowContract("demo/callee", calleeBytes, 256, 8, 0, 500, 0),
    );
    const badU8Res = verifyClosureBundle(badU8Dir);
    assert.equal(badU8Res.ok, false, "passing 300 to u8-proved callee must be rejected");
    if (!badU8Res.ok) {
      assert.equal(badU8Res.code, "contract-precondition-failed");
      assert.equal(badU8Res.slot_id, "caller");
    }

    // 2. Positive: same u8 callee called with 255 (fits exact clamped [0, 255]) -> PASSES.
    const caller255 = movEsiCallCallee(255);
    const okU8Dir = join(tmp, "ok-u8-255");
    writeBundle(
      okU8Dir,
      "demo/ok_u8",
      caller255,
      calleeBytes,
      makeNarrowContract("demo/caller", caller255, 256, 64, 0, 500, 16),
      makeNarrowContract("demo/callee", calleeBytes, 256, 8, 0, 500, 0),
    );
    const okU8Res = verifyClosureBundle(okU8Dir);
    assert.equal(okU8Res.ok, true, JSON.stringify(okU8Res));

    // Also verify end-to-end via verifyCatalogBundle (zero catalog verify path).
    const catOkRes = verifyCatalogBundle(okU8Dir, false);
    assert.equal(catOkRes.ok, true, catOkRes.message);
    assert.equal(catOkRes.closure?.slots_verified, 2);
    assert.equal(catOkRes.closure?.edges_verified, 1);

    // 3. Negative: u16 callee declares max: 100000 (proved under clamped [0, 65535] on a 65536 B buffer),
    //    caller passes 70000 -> MUST fail closed!
    const caller70k = movEsiCallCallee(70000);
    const badU16Dir = join(tmp, "bad-u16-70k");
    writeBundle(
      badU16Dir,
      "demo/bad_u16",
      caller70k,
      calleeBytes,
      makeNarrowContract("demo/caller", caller70k, 65536, 64, 0, 100000, 16),
      makeNarrowContract("demo/callee", calleeBytes, 65536, 16, 0, 100000, 0),
    );
    const badU16Res = verifyClosureBundle(badU16Dir);
    assert.equal(badU16Res.ok, false, "passing 70000 to u16-proved callee must be rejected");
    if (!badU16Res.ok) {
      assert.equal(badU16Res.code, "contract-precondition-failed");
      assert.equal(badU16Res.slot_id, "caller");
    }

    const catBadRes = verifyCatalogBundle(badU16Dir, false);
    assert.equal(catBadRes.ok, false, "verifyCatalogBundle must refuse closure bundle with failed callee precondition");
    assert.equal(catBadRes.code, "contract-precondition-failed");

    // 4. Negative: inverted narrow entry range (width: 8, min: 300, max: 500) -> MUST fail closed.
    const invDir = join(tmp, "inv-u8");
    writeBundle(
      invDir,
      "demo/inv_u8",
      caller300,
      calleeBytes,
      makeNarrowContract("demo/caller", caller300, 256, 64, 0, 500, 16),
      makeNarrowContract("demo/callee", calleeBytes, 256, 8, 300, 500, 0),
    );
    const invRes = verifyClosureBundle(invDir);
    assert.equal(invRes.ok, false, "inverted narrow param range must fail closed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
