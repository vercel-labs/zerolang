import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const TIME_DIR = join(ROOT, "catalog", "time");

function mkI64(n: bigint): WasmValue {
  const u = BigInt.asUintN(64, n);
  return i64Val(Number(u & 0xffffffffn) | 0, Number((u >> 32n) & 0xffffffffn) | 0);
}

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array;
} {
  const hex = readFileSync(join(TIME_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`${name}/wasm32 parse failed: ${parsed.error.message}`);
  const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
  if (!decoded.ok) throw new Error(`${name}/wasm32 decode failed: ${decoded.error}`);
  const inst = instantiateModule(decoded.module);
  if (!inst.ok) throw new Error(`${name}/wasm32 instantiate failed: ${inst.error}: ${inst.detail}`);
  const mem = inst.instance.memories[0]!.bytes;
  return {
    mem,
    call(args: WasmValue[]): WasmValue {
      const res = callExport(inst.instance, name, args);
      assert.equal(res.status, "returned", `${name}/wasm32 call failed: ${res.status}`);
      return res.values[0]!;
    },
  };
}

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function asI64(v: WasmValue): bigint {
  assert.equal(v.tag, VAL_I64);
  const u = (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
  return BigInt.asIntN(64, u);
}

function buildTzifV2Block(
  verChar: number,
  transitions: number[],
  typeIndices: number[],
  ttinfos: [number, number, number][],
  abbrs: string,
): Buffer {
  const hdr = Buffer.alloc(44);
  hdr.write("TZif", 0, "ascii");
  hdr[4] = verChar;
  hdr.writeUInt32BE(0, 20);
  hdr.writeUInt32BE(0, 24);
  hdr.writeUInt32BE(0, 28);
  hdr.writeUInt32BE(transitions.length, 32);
  hdr.writeUInt32BE(ttinfos.length, 36);
  hdr.writeUInt32BE(abbrs.length, 40);
  const tBuf = Buffer.alloc(transitions.length * 8);
  for (let i = 0; i < transitions.length; i++) {
    tBuf.writeBigInt64BE(BigInt(transitions[i]!), i * 8);
  }
  const idxBuf = Buffer.from(typeIndices);
  const infoBuf = Buffer.alloc(ttinfos.length * 6);
  for (let i = 0; i < ttinfos.length; i++) {
    const [utoff, isdst, abbrIdx] = ttinfos[i]!;
    infoBuf.writeInt32BE(utoff, i * 6);
    infoBuf[i * 6 + 4] = isdst;
    infoBuf[i * 6 + 5] = abbrIdx;
  }
  return Buffer.concat([hdr, tBuf, idxBuf, infoBuf, Buffer.from(abbrs, "ascii")]);
}

function buildFullTzifV2File(
  verChar: number,
  transitions: number[],
  typeIndices: number[],
  ttinfos: [number, number, number][],
  abbrs: string,
): { file: Buffer; expectedV2Off: number } {
  const v1Hdr = Buffer.alloc(44);
  v1Hdr.write("TZif", 0, "ascii");
  v1Hdr[4] = verChar;
  v1Hdr.writeUInt32BE(0, 20);
  v1Hdr.writeUInt32BE(0, 24);
  v1Hdr.writeUInt32BE(0, 28);
  v1Hdr.writeUInt32BE(transitions.length, 32);
  v1Hdr.writeUInt32BE(ttinfos.length, 36);
  v1Hdr.writeUInt32BE(abbrs.length, 40);
  const v1BodyLen = transitions.length * 5 + ttinfos.length * 6 + abbrs.length;
  const v1Body = Buffer.alloc(v1BodyLen);
  const v2Block = buildTzifV2Block(verChar, transitions, typeIndices, ttinfos, abbrs);
  return { file: Buffer.concat([v1Hdr, v1Body, v2Block]), expectedV2Off: 44 + v1BodyLen };
}

test("Stdlib Area 23 (time): all 37 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  const entries = readdirSync(TIME_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 37, "expected 37 catalog/time bundles (31 existing + 6 new depth routines)");

  for (const entry of entries) {
    const dir = join(TIME_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(TIME_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/time bundles must qualify cleanly");
});

test("Stdlib Area 23 (time): Hinnant civil_from_days <-> days_from_civil + iso8601_fmt_date + weekday round-trip", () => {
  const dates: [number, number, number, string, number, number][] = [
    // [year, month, day, iso, weekday(0=Sun), iso_weekday(1=Mon..7=Sun)]
    [0, 1, 1, "0000-01-01", 6, 6],
    [1969, 12, 31, "1969-12-31", 3, 3],
    [1970, 1, 1, "1970-01-01", 4, 4],
    [1999, 12, 31, "1999-12-31", 5, 5],
    [2000, 2, 29, "2000-02-29", 2, 2],
    [2024, 2, 29, "2024-02-29", 4, 4],
    [2100, 3, 1, "2100-03-01", 1, 1],
    [9999, 12, 31, "9999-12-31", 5, 5],
  ];

  const dfc = loadWasm("days_from_civil");
  const cfd = loadWasm("civil_from_days");
  const fmt = loadWasm("iso8601_fmt_date");
  const wd = loadWasm("weekday_from_days");
  const iwd = loadWasm("iso_weekday_from_days");

  for (const [y, m, d, expectedStr, expWd, expIsoWd] of dates) {
    const days = asI64(dfc.call([i32Val(y), i32Val(m), i32Val(d)]));
    assert.equal(asI32(wd.call([mkI64(days)])), expWd, `weekday for ${expectedStr}`);
    assert.equal(asI32(iwd.call([mkI64(days)])), expIsoWd, `iso_weekday for ${expectedStr}`);

    const st = asI32(cfd.call([mkI64(days), i32Val(64)]));
    assert.equal(st, 0, `civil_from_days status for ${expectedStr}`);
    const dv = new DataView(cfd.mem.buffer, cfd.mem.byteOffset + 64, 12);
    assert.equal(dv.getUint32(0, true), y, `year round-trip for ${expectedStr}`);
    assert.equal(dv.getUint32(4, true), m, `month round-trip for ${expectedStr}`);
    assert.equal(dv.getUint32(8, true), d, `day round-trip for ${expectedStr}`);

    const n = asI32(fmt.call([i32Val(128), i32Val(y), i32Val(m), i32Val(d)]));
    assert.equal(n, 10);
    assert.equal(Buffer.from(fmt.mem.slice(128, 138)).toString("ascii"), expectedStr);
  }
});

test("Stdlib Area 23 (time): composed RFC 8536 TZif v2/v3 pipeline + DST gap/fold + POSIX TZ + ISO 8601 formatting", () => {
  const { file, expectedV2Off } = buildFullTzifV2File(
    0x32,
    [1710054000, 1730613600, 1741503600],
    [1, 0, 1],
    [[-18000, 0, 0], [-14400, 1, 4]],
    "EST\0EDT\0",
  );

  const hdrParse = loadWasm("tzif_hdr_parse");
  const v2OffMod = loadWasm("tzif_v2_offset");
  const lookup = loadWasm("tzif_lookup_utc_offset");
  const classify = loadWasm("tz_classify_local");
  const posix = loadWasm("posix_tz_parse_offset");
  const fmtOff = loadWasm("iso8601_fmt_offset");
  const parseOff = loadWasm("iso8601_parse_offset");

  hdrParse.mem.set(file, 64);
  assert.equal(asI32(hdrParse.call([i32Val(64), i32Val(file.length), i32Val(512)])), 2);
  const hdv = new DataView(hdrParse.mem.buffer, hdrParse.mem.byteOffset + 512, 24);
  assert.equal(hdv.getUint32(12, true), 3, "v1 timecnt == 3");
  assert.equal(hdv.getUint32(16, true), 2, "v1 typecnt == 2");

  v2OffMod.mem.set(file, 64);
  const v2Off = asI32(v2OffMod.call([i32Val(64), i32Val(file.length)]));
  assert.equal(v2Off, expectedV2Off);

  const v2Slice = file.subarray(v2Off);
  lookup.mem.set(v2Slice, 64);

  const probes: [bigint, number, number, number, string][] = [
    [1700000000n, -18000, 0, 0, "-05:00"],
    [1710054000n, -14400, 1, 4, "-04:00"],
    [1720000000n, -14400, 1, 4, "-04:00"],
    [1730613600n, -18000, 0, 0, "-05:00"],
    [1750000000n, -14400, 1, 4, "-04:00"],
  ];

  for (const [sec, expOff, expDst, expAbbr, expIsoOff] of probes) {
    assert.equal(asI32(lookup.call([i32Val(64), i32Val(v2Slice.length), mkI64(sec), i32Val(512)])), 0);
    const dv = new DataView(lookup.mem.buffer, lookup.mem.byteOffset + 512, 12);
    const utoff = dv.getInt32(0, true);
    assert.equal(utoff, expOff);
    assert.equal(dv.getUint32(4, true), expDst);
    assert.equal(dv.getUint32(8, true), expAbbr);

    // Format UTC offset as ISO 8601 ±HH:MM and round-trip through iso8601_parse_offset
    assert.equal(asI32(fmtOff.call([i32Val(64), mkI64(BigInt(utoff))])), 6);
    const formatted = Buffer.from(fmtOff.mem.slice(64, 70)).toString("ascii");
    assert.equal(formatted, expIsoOff);
    parseOff.mem.set(Buffer.from(formatted, "ascii"), 64);
    assert.equal(asI32(parseOff.call([i32Val(64), i32Val(6)])), utoff);
  }

  // DST spring-forward GAP (kind=2) and fall-back FOLD (kind=3)
  assert.equal(asI32(classify.call([mkI64(1710035999n), mkI64(1710054000n), mkI64(-18000n), mkI64(-14400n)])), 0);
  assert.equal(asI32(classify.call([mkI64(1710037800n), mkI64(1710054000n), mkI64(-18000n), mkI64(-14400n)])), 2);
  assert.equal(asI32(classify.call([mkI64(1710039600n), mkI64(1710054000n), mkI64(-18000n), mkI64(-14400n)])), 1);
  assert.equal(asI32(classify.call([mkI64(1730595599n), mkI64(1730613600n), mkI64(-14400n), mkI64(-18000n)])), 0);
  assert.equal(asI32(classify.call([mkI64(1730597400n), mkI64(1730613600n), mkI64(-14400n), mkI64(-18000n)])), 3);
  assert.equal(asI32(classify.call([mkI64(1730599200n), mkI64(1730613600n), mkI64(-14400n), mkI64(-18000n)])), 1);

  // POSIX TZ offset parser (west=negative UTC, east=positive UTC, TZif v3 167h bound)
  for (const [s, expConsumed, expUtc] of [["5EDT", 1, -18000], ["-5:30", 5, 19800], ["167:59:59", 9, -604799]] as const) {
    const b = Buffer.from(s, "ascii");
    posix.mem.set(b, 64);
    assert.equal(asI32(posix.call([i32Val(64), i32Val(b.length), i32Val(256)])), expConsumed);
    const dv = new DataView(posix.mem.buffer, posix.mem.byteOffset + 256, 4);
    assert.equal(dv.getInt32(0, true), expUtc);
  }
});
