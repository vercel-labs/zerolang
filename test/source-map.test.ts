import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

import { parseHexInput, parseHexSource } from "../src/verify/parse-hex.ts";
import {
  labelOffset,
  lineAtOffset,
  MAX_GAP_FILL,
  measureParsedHexWithGaps,
  packHexWithGaps,
  parseHexWithGaps,
  parseHexWithGapsFromSource,
  parseHexWithMap,
  type ByteSourceMap,
  type ParseMapResult,
  type SourceLine,
} from "../src/verify/source-map.ts";
import { ROOT } from "./harness.ts";

const PROGRAM = [
  "0000: ; entry:",
  "0000: 31 c0          ; xor eax, eax",
  "0002: 74 fc          ; jz entry",
  "0004: c3             ; ret",
  "0005: de ad be ef    ; data: constant table",
  "0009: ; code:",
  "0009: c3             ; ret",
  "",
].join("\n");

function mapOf(text: string, file: string = "leaf.hex"): ByteSourceMap {
  const parsed = parseHexWithMap(text, file);
  assert.equal(parsed.ok, true, parsed.ok === false ? parsed.error.message : "");
  return (parsed as { ok: true; map: ByteSourceMap }).map;
}

function linesOf(text: string): SourceLine[] {
  return mapOf(text).lines;
}

test("the map carries exactly the bytes parseHexInput carries", () => {
  const accepted = [
    "31 c0",
    "0000: 31 c0          ; xor eax, eax\n0002: c3",
    "31c0\nc3",
    "; a comment with no bytes\n31 c0",
    "   \n\t31\tc0  \n",
    "0x10: 90",
    "0000: 31 c0\r\n0002: c3\r\n",
    PROGRAM,
  ];
  for (const text of accepted) {
    const plain = parseHexInput(text);
    assert.equal(plain.ok, true, text);
    const parsed = parseHexWithMap(text, "leaf.hex");
    assert.equal(parsed.ok, true, text);
    if (plain.ok && parsed.ok) {
      assert.deepEqual(parsed.map.bytes, plain.bytes, text);
    }
  }

  const rejected = ["", "   \n ; only a comment\n", "31 zz", "3 1c0", "zzzz: 31"];
  for (const text of rejected) {
    const plain = parseHexInput(text);
    assert.equal(plain.ok, false, text);
    const parsed = parseHexWithMap(text, "leaf.hex");
    assert.equal(parsed.ok, false, text);
    if (plain.ok === false && parsed.ok === false) {
      assert.deepEqual(parsed.error, plain.error, text);
    }
  }
});

test("every catalog hex file maps byte for byte, with contiguous line ranges", () => {
  const catalog = join(ROOT, "catalog");
  const files = readdirSync(catalog, { recursive: true })
    .map((entry) => String(entry))
    .filter((entry) => entry.endsWith(".hex"));
  assert.ok(files.length > 0, "catalog hex files found");

  for (const relative of files) {
    const text = readFileSync(join(catalog, relative), "utf8");
    const parsed = parseHexWithMap(text, relative);
    assert.equal(parsed.ok, true, relative);
    const plain = parseHexInput(text);
    assert.equal(plain.ok, true, relative);
    if (plain.ok) {
      assert.deepEqual(parsed.map.bytes, plain.bytes, relative);
    }

    let next = 0;
    for (const record of parsed.map.lines) {
      assert.equal(record.startByte, next, relative + " line " + String(record.line));
      assert.equal(record.endByte - record.startByte, bytesOnLine(record.rawText), relative);
      next = record.endByte;
    }
    assert.equal(next, parsed.map.bytes.length, relative);
  }
});

function bytesOnLine(raw: string): number {
  const body = raw.includes(";") ? raw.slice(0, raw.indexOf(";")) : raw;
  let text = body.trim();
  const colon = text.indexOf(":");
  if (colon >= 0 && colon <= 8) {
    text = text.slice(colon + 1).trim();
  }
  let count = 0;
  for (const token of text.split(/\s+/)) {
    if (token.length > 0) {
      count += token.length / 2;
    }
  }
  return count;
}

test("each line records its byte range, ruler, label, comment, and raw text", () => {
  const map = mapOf(PROGRAM);
  assert.deepEqual(map.bytes, [0x31, 0xc0, 0x74, 0xfc, 0xc3, 0xde, 0xad, 0xbe, 0xef, 0xc3]);

  assert.deepEqual(map.lines, [
    {
      file: "leaf.hex",
      line: 1,
      startByte: 0,
      endByte: 0,
      spanKind: "code",
      rulerOffset: 0,
      label: "entry",
      comment: "",
      rawText: "0000: ; entry:",
    },
    {
      file: "leaf.hex",
      line: 2,
      startByte: 0,
      endByte: 2,
      spanKind: "code",
      rulerOffset: 0,
      label: null,
      comment: "xor eax, eax",
      rawText: "0000: 31 c0          ; xor eax, eax",
    },
    {
      file: "leaf.hex",
      line: 3,
      startByte: 2,
      endByte: 4,
      spanKind: "code",
      rulerOffset: 2,
      label: null,
      comment: "jz entry",
      rawText: "0002: 74 fc          ; jz entry",
    },
    {
      file: "leaf.hex",
      line: 4,
      startByte: 4,
      endByte: 5,
      spanKind: "code",
      rulerOffset: 4,
      label: null,
      comment: "ret",
      rawText: "0004: c3             ; ret",
    },
    {
      file: "leaf.hex",
      line: 5,
      startByte: 5,
      endByte: 9,
      spanKind: "data",
      rulerOffset: 5,
      label: null,
      comment: "constant table",
      rawText: "0005: de ad be ef    ; data: constant table",
    },
    {
      file: "leaf.hex",
      line: 6,
      startByte: 9,
      endByte: 9,
      spanKind: "code",
      rulerOffset: 9,
      label: null,
      comment: "",
      rawText: "0009: ; code:",
    },
    {
      file: "leaf.hex",
      line: 7,
      startByte: 9,
      endByte: 10,
      spanKind: "code",
      rulerOffset: 9,
      label: null,
      comment: "ret",
      rawText: "0009: c3             ; ret",
    },
  ]);
});

test("an offset resolves to the line that holds it, by binary search only", () => {
  const map = mapOf(PROGRAM);

  assert.equal(lineAtOffset(map, 0)?.line, 2);
  assert.equal(lineAtOffset(map, 1)?.line, 2);
  assert.equal(lineAtOffset(map, 2)?.line, 3);
  assert.equal(lineAtOffset(map, 3)?.line, 3);
  assert.equal(lineAtOffset(map, 4)?.line, 4);
  assert.equal(lineAtOffset(map, 5)?.line, 5);
  assert.equal(lineAtOffset(map, 8)?.line, 5);
  assert.equal(lineAtOffset(map, 9)?.line, 7);
  assert.equal(lineAtOffset(map, 10), null);
  assert.equal(lineAtOffset(map, -1), null);
  assert.equal(lineAtOffset(map, 2.5), null);

  const rows: string[] = [];
  for (let i = 0; i < 512; i++) {
    rows.push(i.toString(16).padStart(4, "0") + ": " + (i % 256).toString(16).padStart(2, "0"));
  }
  const long = mapOf(rows.join("\n"));
  assert.equal(long.bytes.length, 512);
  for (let i = 0; i < 512; i++) {
    const record = lineAtOffset(long, i);
    assert.equal(record?.line, i + 1, String(i));
    assert.equal(record?.startByte, i);
    assert.equal(record?.rulerOffset, i);
  }
  assert.equal(lineAtOffset(long, 512), null);
});

test("labels follow the `name:` annotation syntax and a label alone marks the next byte", () => {
  const text = [
    "; loop_start: dec rax",
    "48 ff c8",
    "; .inner:",
    "90",
    "c3",
    "; end:",
    "",
  ].join("\n");
  const map = mapOf(text);
  const lines = map.lines;

  assert.equal(lines[0]?.label, "loop_start");
  assert.equal(lines[0]?.comment, "dec rax");
  assert.equal(lines[2]?.label, ".inner");
  assert.equal(lines[2]?.startByte, 3);
  assert.equal(lines[2]?.endByte, 3);
  assert.equal(lines[5]?.label, "end");
  assert.equal(lines[5]?.startByte, 5);

  assert.equal(labelOffset(map, "loop_start"), 0);
  assert.equal(labelOffset(map, ".inner"), 3);
  assert.equal(labelOffset(map, "end"), 5);
  assert.equal(labelOffset(map, "missing"), null);
  assert.equal(labelOffset(map, "data"), null);
  assert.equal(labelOffset(map, "code"), null);
});

test("a colon inside an annotation is not a label unless the head is a label name", () => {
  const source = [
    "90 ; mov al, byte [rdi:0]",
    "90 ; 9lives: nope",
    "90 ; a-b: nope",
    "90 ; xor eax, eax",
  ].join("\n");
  const lines = linesOf(source);
  assert.equal(lines[0]?.label, null);
  assert.equal(lines[0]?.comment, "mov al, byte [rdi:0]");
  assert.equal(lines[1]?.label, null);
  assert.equal(lines[1]?.comment, "9lives: nope");
  assert.equal(lines[2]?.label, null);
  assert.equal(lines[2]?.comment, "a-b: nope");
  assert.equal(lines[3]?.label, null);
  assert.equal(lines[3]?.comment, "xor eax, eax");
});

test("`data:` and `code:` mark spans from their line onward and are never labels", () => {
  const text = [
    "31 c0",
    "; data: ELF header bytes",
    "7f 45 4c 46",
    "00 00 00 00",
    "; code:",
    "c3",
    "",
  ].join("\n");
  const map = mapOf(text);
  assert.deepEqual(
    map.lines.map((record) => record.spanKind),
    ["code", "data", "data", "data", "code", "code"],
  );
  assert.equal(map.lines[1]?.comment, "ELF header bytes");
  assert.equal(map.lines[1]?.label, null);
  assert.equal(map.lines[4]?.comment, "");
  assert.equal(labelOffset(map, "data"), null);
  assert.equal(labelOffset(map, "code"), null);

  const dataOnly = mapOf("; data:\nde ad be ef");
  assert.equal(dataOnly.lines[0]?.spanKind, "data");
  assert.equal(dataOnly.lines[1]?.spanKind, "data");

  const markerInsideComment = mapOf("90 ; note: this says data: not a marker");
  assert.equal(markerInsideComment.lines[0]?.spanKind, "code");
  assert.equal(markerInsideComment.lines[0]?.label, "note");
});

test("generated sources keep byte identity and contiguous framing", () => {
  const pieces = [
    "31 c0",
    "31c0",
    "90 90",
    "0000: 31 c0",
    "0x10: 90",
    "0010: 48 85 f6 ; test rsi, rsi",
    "de ad be ef ; data: table",
    "; code:",
    "; loop: dec rax",
    "; only a note",
    "",
    "  ",
    "\t",
  ];
  let seed = 12345;
  for (let round = 0; round < 300; round++) {
    const count = 1 + (seed % 6);
    const chosen: string[] = [];
    for (let i = 0; i < count; i++) {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      chosen.push(pieces[seed % pieces.length] as string);
    }
    const text = chosen.join("\n");
    const plain = parseHexInput(text);
    const parsed = parseHexWithMap(text, "generated.hex");
    assert.equal(parsed.ok, plain.ok, text);
    if (plain.ok && parsed.ok) {
      assert.deepEqual(parsed.map.bytes, plain.bytes, text);
      let next = 0;
      for (const record of parsed.map.lines) {
        assert.equal(record.startByte, next, text);
        assert.equal(record.endByte - record.startByte, bytesOnLine(record.rawText), text);
        next = record.endByte;
      }
      assert.equal(next, parsed.map.bytes.length, text);
      assert.equal(lineAtOffset(parsed.map, parsed.map.bytes.length), null, text);
    }
  }
});

test("a trailing byte-less line and CRLF line endings keep their byte ranges", () => {
  const map = mapOf("31c0 ; two bytes\r\n\r\nc3\r\n", "crlf.hex");
  assert.deepEqual(map.bytes, [0x31, 0xc0, 0xc3]);
  assert.deepEqual(
    map.lines.map((record) => [record.line, record.startByte, record.endByte, record.comment]),
    [
      [1, 0, 2, "two bytes"],
      [3, 2, 3, ""],
    ],
  );
});

test("the map keeps every written line, including the blank ones, without their terminators", () => {
  const map = mapOf("31c0 ; two bytes\r\n\r\nc3\r\n", "crlf.hex");
  assert.deepEqual(map.sourceLines, ["31c0 ; two bytes", "", "c3", ""]);
  /* A line that carries no bytes and no annotation is context only: it frames nothing. */
  assert.deepEqual(map.lines.map((record) => record.line), [1, 3]);
});

test("parseHexWithGaps fills valid gaps and refuses cumulative gaps past the limit", () => {
  const valid = parseHexWithGaps("0000: 7f 45\n0008: 90\n", "gap.hex");
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.deepEqual(valid.map.bytes, [0x7f, 0x45, 0, 0, 0, 0, 0, 0, 0x90]);
    assert.equal(lineAtOffset(valid.map, 0)?.line, 1);
    assert.equal(lineAtOffset(valid.map, 4), null);
    assert.equal(lineAtOffset(valid.map, 8)?.line, 2);
  }

  /* Two gaps each below MAX_GAP_FILL whose sum exceeds MAX_GAP_FILL must be refused
     before allocating either gap. */
  const step = Math.floor(MAX_GAP_FILL * 0.6);
  const multiGap = [
    "00000000: 7f",
    step.toString(16).padStart(8, "0") + ": 00",
    (step * 2).toString(16).padStart(8, "0") + ": 00",
    "",
  ].join("\n");
  const refused = parseHexWithGaps(multiGap, "multi-gap.hex");
  assert.equal(refused.ok, false);
  if (refused.ok === false) {
    assert.equal(refused.error.code, "ruler-gap");
    assert.equal(refused.error.line, 3);
  }
});

test("packHexWithGaps matches parseHexWithGaps on contiguous, gapped, le32, and refused inputs", () => {
  const cases: readonly { name: string; text: string; expectedGaps: number }[] = [
    { name: "contiguous", text: "0000: 31 c0 ; xor\n0002: c3 ; ret\n", expectedGaps: 0 },
    { name: "gapped", text: "0000: 7f 45\n0008: 90\n", expectedGaps: 6 },
    { name: "trailing-empty-ruler", text: "0000: 7f 45\n0008: ; pad\n", expectedGaps: 6 },
    { name: "le32-gapped", text: "# word-order: le32\n0000: aa0103e0\n0008: 31 c0\n", expectedGaps: 4 },
  ];

  for (const tc of cases) {
    const packed = packHexWithGaps(tc.text);
    const mapped = parseHexWithGaps(tc.text, tc.name + ".hex");
    assert.equal(packed.ok, true, tc.name);
    assert.equal(mapped.ok, true, tc.name);
    if (packed.ok && mapped.ok) {
      assert.equal(packed.gaps, tc.expectedGaps, tc.name);
      assert.deepEqual(Array.from(packed.buffer), mapped.map.bytes, tc.name);
    }

    const src = parseHexSource(tc.text);
    assert.equal(src.ok, true, tc.name);
    if (src.ok && mapped.ok) {
      const measured = measureParsedHexWithGaps(src.source, MAX_GAP_FILL);
      assert.equal(measured.ok, true, tc.name);
      if (measured.ok) {
        assert.equal(measured.totalBytes, mapped.map.bytes.length, tc.name);
      }
      const fromSrc = parseHexWithGapsFromSource(src.source, tc.name + ".hex", MAX_GAP_FILL);
      assert.deepEqual(fromSrc, mapped, tc.name);
    }
  }

  const step = Math.floor(MAX_GAP_FILL * 0.6);
  const refusals: readonly { text: string; code: string; line: number }[] = [
    { text: "; empty\n", code: "empty-input", line: 0 },
    { text: "0000: zz 90\n", code: "bad-hex", line: 1 },
    { text: "xyz: 90\n", code: "bad-offset", line: 1 },
    { text: "0004: 90 90\n0002: c3\n", code: "ruler-backwards", line: 2 },
    {
      text: [
        "00000000: 7f",
        step.toString(16).padStart(8, "0") + ": 00",
        (step * 2).toString(16).padStart(8, "0") + ": 00",
        "",
      ].join("\n"),
      code: "ruler-gap",
      line: 3,
    },
  ];

  for (const r of refusals) {
    const packed = packHexWithGaps(r.text);
    assert.equal(packed.ok, false, r.code);
    if (packed.ok === false) {
      assert.equal(packed.error.code, r.code);
      assert.equal(packed.error.line, r.line);
    }
  }
});
