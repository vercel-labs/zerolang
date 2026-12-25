import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, runCli } from "./harness.ts";
import { parsePerfScript } from "../src/profile/perf-script.ts";

type HotLine = {
  file: string;
  line: number;
  offset: number;
  spanKind: string;
  label: string | null;
  rangeId: string | null;
  authorComment: string;
  samples: number;
  period: number;
  sharePermille: number;
  periodSharePermille: number;
};

type HotRange = {
  rangeId: string;
  startOffset: number;
  endOffset: number;
  samples: number;
  period: number;
  sharePermille: number;
  periodSharePermille: number;
};

type UnmappedIp = { ip: string; samples: number; period: number; reason: string };

type ProfileReport = {
  ok: boolean;
  code: string;
  file: string;
  loadVa: string;
  samples: number;
  period: number;
  mappedSamples: number;
  mappedPeriod: number;
  unmappedSamples: number;
  unmappedPeriod: number;
  unmappedIps: UnmappedIp[];
  hotLines: HotLine[];
  hotRanges: HotRange[];
  listing: string[];
  limits: { hotLines: number; hotRanges: number };
};

const FIXTURES = join(ROOT, "test", "fixtures", "perf");
const HEX = join(FIXTURES, "drop.hex");
const BASE = "0x555555554000";

function profile(args: readonly string[]): { status: number; report: ProfileReport } {
  const result = runCli(["profile", ...args]);
  assert.equal(result.stderr, "", "profile writes nothing to stderr");
  return { status: result.status, report: JSON.parse(result.stdout) as ProfileReport };
}

/** A hex source and a perf recording, written to a fresh directory. */
function source(hex: string, perf: string): { hex: string; perf: string } {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-profile-"));
  const hexPath = join(dir, "prog.hex");
  const perfPath = join(dir, "perf.txt");
  writeFileSync(hexPath, hex);
  writeFileSync(perfPath, perf);
  return { hex: hexPath, perf: perfPath };
}

test("every sample maps to its line, label, and range", () => {
  const perf = join(FIXTURES, "ip-period-event.perf-script.txt");
  const { status, report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);

  assert.equal(status, 0);
  assert.equal(report.ok, true);
  assert.equal(report.code, "profiled");
  assert.equal(report.file, HEX);
  assert.equal(report.loadVa, BASE);
  assert.equal(report.samples, 8);
  assert.equal(report.period, 506250);
  assert.equal(report.mappedSamples, 6);
  assert.equal(report.mappedPeriod, 356250);
  assert.equal(report.unmappedSamples, 2);
  assert.equal(report.unmappedPeriod, 150000);

  assert.deepEqual(
    report.hotLines.map((line) => [line.line, line.offset, line.label, line.rangeId, line.samples, line.period, line.sharePermille]),
    [
      [2, 2, null, "entry", 2, 75000, 250],
      [1, 0, "entry", "entry", 1, 250000, 125],
      [4, 7, "copy", "copy", 1, 12500, 125],
      [5, 9, null, "copy", 1, 12500, 125],
      [8, 19, null, "copy", 1, 6250, 125],
    ],
  );
  assert.equal(report.hotLines[1]?.authorComment, "xor eax, eax");
  assert.equal(report.hotLines[1]?.spanKind, "code");
  assert.equal(report.hotLines[0]?.label, null, "a line without its own label reports none");
  assert.equal(report.hotLines[0]?.periodSharePermille, 148);
  assert.equal(report.hotLines[1]?.periodSharePermille, 494);
  assert.equal(report.hotLines[2]?.periodSharePermille, 25);

  assert.deepEqual(report.hotRanges, [
    { rangeId: "entry", startOffset: 0, endOffset: 7, samples: 3, period: 325000, sharePermille: 375, periodSharePermille: 642 },
    { rangeId: "copy", startOffset: 7, endOffset: 22, samples: 3, period: 31250, sharePermille: 375, periodSharePermille: 62 },
    { rangeId: "done", startOffset: 22, endOffset: 23, samples: 0, period: 0, sharePermille: 0, periodSharePermille: 0 },
  ]);
});

test("an IP outside the bytes is counted as unmapped and named", () => {
  const perf = join(FIXTURES, "ip-period-event.perf-script.txt");
  const { report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);

  assert.deepEqual(report.unmappedIps, [
    { ip: "0x555555554100", samples: 1, period: 100000, reason: "past-end" },
    { ip: "0x555555553000", samples: 1, period: 50000, reason: "below-load-va" },
  ]);
});

test("the listing marks every source line with its sample share and count", () => {
  const perf = join(FIXTURES, "ip-period-event.perf-script.txt");
  const { report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);
  const sourceLines = readFileSync(HEX, "utf8").split("\n");

  assert.equal(report.listing.length, 9);
  assert.equal(report.listing[0], " 12.5%      1 " + sourceLines[0]);
  assert.equal(report.listing[1], " 25.0%      2 " + sourceLines[1]);
  assert.equal(report.listing[2], "  0.0%      0 " + sourceLines[2]);
  assert.equal(report.listing[8], "  0.0%      0 " + sourceLines[8]);
});

test("default perf script output gives the period from the header line", () => {
  const perf = join(FIXTURES, "default-script.perf-script.txt");
  const { status, report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);

  assert.equal(status, 0);
  assert.equal(report.samples, 3);
  assert.equal(report.period, 375000);
  assert.equal(report.mappedSamples, 2);
  assert.equal(report.mappedPeriod, 125000);
  assert.deepEqual(
    report.hotLines.map((line) => [line.offset, line.label, line.samples, line.period, line.sharePermille, line.periodSharePermille]),
    [
      [0, "entry", 1, 100000, 333, 267],
      [22, "done", 1, 25000, 333, 67],
    ],
  );
  assert.deepEqual(report.unmappedIps, [
    { ip: "0x555555554022", samples: 1, period: 250000, reason: "past-end" },
  ]);
});

test("without --load-va the base is zero and every IP is past the end", () => {
  const perf = join(FIXTURES, "default-script.perf-script.txt");
  const { report } = profile(["--file", HEX, "--perf-input", perf]);

  assert.equal(report.loadVa, "0x0");
  assert.equal(report.mappedSamples, 0);
  assert.equal(report.unmappedSamples, 3);
  assert.deepEqual(report.hotLines, []);
  assert.deepEqual(report.hotRanges.map((range) => range.samples), [0, 0, 0]);
});

test("--top limits the hot lines and the hot ranges", () => {
  const perf = join(FIXTURES, "ip-period-event.perf-script.txt");
  const { report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE, "--top", "1"]);

  assert.equal(report.limits.hotLines, 1);
  assert.equal(report.limits.hotRanges, 1);
  assert.equal(report.hotLines.length, 1);
  assert.deepEqual(report.hotRanges.map((range) => range.rangeId), ["entry"]);
});

test("hex bytes are refused with the parse error before any sample is read", () => {
  const paths = source("0000: 31 c0\n0002: zz\n", "       555555554000    100000 cycles\n");
  const { status, report } = profile(["--file", paths.hex, "--perf-input", paths.perf, "--load-va", BASE]);

  assert.equal(status, 1);
  assert.equal((report as unknown as { ok: boolean; code: string }).code, "bad-hex");
  assert.equal((report as unknown as { line: number }).line, 2);
});

test("a line that is not an address is refused with its line number", () => {
  const perf = join(FIXTURES, "bad-sample.perf-script.txt");
  const { status, report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);

  assert.equal(status, 1);
  const refused = report as unknown as { ok: boolean; code: string; line: number; text: string };
  assert.equal(refused.ok, false);
  assert.equal(refused.code, "perf-bad-ip");
  assert.equal(refused.line, 3);
  assert.equal(refused.text, "not-an-address");
});

test("a recording with no samples is refused", () => {
  const perf = join(FIXTURES, "no-samples.perf-script.txt");
  const { status, report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);

  assert.equal(status, 1);
  const refused = report as unknown as { ok: boolean; code: string };
  assert.equal(refused.ok, false);
  assert.equal(refused.code, "perf-empty");
});

test("profile usage errors exit 2", () => {
  for (const args of [
    ["--file", HEX],
    ["--perf-input", join(FIXTURES, "no-samples.perf-script.txt")],
    ["--file", HEX, "--perf-input", join(FIXTURES, "no-samples.perf-script.txt"), "--load-va", "zz"],
    ["--file", HEX, "--perf-input", join(FIXTURES, "no-samples.perf-script.txt"), "--top", "0"],
    ["--file", join(FIXTURES, "absent.hex"), "--perf-input", join(FIXTURES, "no-samples.perf-script.txt")],
  ]) {
    const result = runCli(["profile", ...args]);
    assert.equal(result.status, 2, args.join(" "));
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /usage/);
  }
});

test("a hand-written pair list puts the address first when it carries 0x", () => {
  const parsed = parsePerfScript("0x555555554000 100000\n0x555555554002 25000\n");

  assert.equal(parsed.ok, true);
  const samples = parsed.ok ? parsed.samples : [];
  assert.deepEqual(samples, [
    { ip: 0x555555554000, ipText: "555555554000", period: 100000, event: "" },
    { ip: 0x555555554002, ipText: "555555554002", period: 25000, event: "" },
  ]);
});

test("a kernel address is a sample with its digits kept, not a refusal", () => {
  const parsed = parsePerfScript("0xffffffff81000000 250000\n");

  assert.equal(parsed.ok, true);
  const samples = parsed.ok ? parsed.samples : [];
  assert.equal(samples.length, 1);
  assert.equal(samples[0]?.ipText, "ffffffff81000000");
  assert.equal(samples[0]?.period, 250000);
});

test("the layouts perf prints are read in perf's field order", () => {
  /* `perf script -F ip,period,event`, `-F ip,period`, `-F ip`, and `-F ip,sym,dso`. */
  const parsed = parsePerfScript(
    [
      "    250000 task-clock:  7fc9d0ab6e05",
      "    250000 7fc9d05a7b4d",
      "7fc9d0ab6e05",
      "7fc9d0ab6e05 [unknown] (/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2)",
      "250000 555555554000",
    ].join("\n"),
  );

  assert.equal(parsed.ok, true);
  const samples = parsed.ok ? parsed.samples : [];
  assert.deepEqual(
    samples.map((one) => [one.ipText, one.period, one.event]),
    [
      ["7fc9d0ab6e05", 250000, "task-clock"],
      ["7fc9d05a7b4d", 250000, ""],
      ["7fc9d0ab6e05", 1, ""],
      ["7fc9d0ab6e05", 1, ""],
      ["555555554000", 250000, ""],
    ],
  );
});

test("a kernel address above 2^53 is a sample, counted as unmapped, not a refusal", () => {
  const perf = join(FIXTURES, "recorded-ip-period-event.perf-script.txt");
  const { status, report } = profile(["--file", HEX, "--perf-input", perf, "--load-va", BASE]);

  assert.equal(status, 0);
  assert.equal(report.samples, 6);
  assert.equal(report.period, 1500000);
  assert.equal(report.mappedSamples, 0);
  assert.equal(report.unmappedSamples, 6);
  assert.deepEqual(report.unmappedIps, [
    { ip: "0x7fc9d0ab6e05", samples: 2, period: 500000, reason: "past-end" },
    { ip: "0x55d72a98fad3", samples: 1, period: 250000, reason: "past-end" },
    { ip: "0x7fc9d05a7b4d", samples: 1, period: 250000, reason: "past-end" },
    { ip: "0xffffffff8127263f", samples: 1, period: 250000, reason: "past-end" },
    { ip: "0xffffffff81301ca0", samples: 1, period: 250000, reason: "past-end" },
  ]);
});

test("a recording from perf script -F ip,period gives the period first", () => {
  const perf = join(FIXTURES, "recorded-ip-period.perf-script.txt");
  const { status, report } = profile(["--file", HEX, "--perf-input", perf]);

  assert.equal(status, 0);
  assert.equal(report.samples, 2);
  assert.equal(report.period, 500000);
  assert.deepEqual(report.unmappedIps.map((one) => [one.ip, one.period]), [
    ["0x7fc9d0ab6e05", 250000],
    ["0xffffffff81301ca0", 250000],
  ]);
});

/** The body of every fenced block that opens as ```lang, whatever title follows the language. */
function fences(section: string, lang: string): string[] {
  const out: string[] = [];
  for (const match of section.matchAll(new RegExp("```" + lang + "[^\\n]*\\n([\\s\\S]*?)```", "g"))) {
    out.push(match[1] as string);
  }
  return out;
}

test("the example in the CLI reference produces the report it prints", () => {
  const page = join(ROOT, "docs", "content", "docs", "cli", "host-execution.mdx");
  const lines = readFileSync(page, "utf8").split("\n");
  const start = lines.findIndex((line) => line.startsWith("## ") && line.includes("`zero profile`"));
  assert.notEqual(start, -1, "the host execution page documents zero profile");
  const next = lines.findIndex((line, index) => index > start && line.startsWith("## "));
  const section = lines.slice(start, next === -1 ? undefined : next).join("\n");

  const commands = fences(section, "sh");
  const json = fences(section, "json");
  assert.equal(commands.length, 1, "the section shows the command");
  assert.equal(json.length, 1, "the section shows the report");

  // Check the documented invocation, but never pass Markdown to a shell.
  const perf = "ip-period-event.perf-script.txt";
  const options = ["--load-va", BASE, "--top", "3"];
  assert.equal(
    commands[0]?.trim().replace(/\\\n\s*/g, ""),
    `cd test/fixtures/perf\nzero profile --file drop.hex --perf-input ${perf} ${options.join(" ")}`,
  );
  const { status, report } = profile(["--file", HEX, "--perf-input", join(FIXTURES, perf), ...options]);
  const documented = JSON.parse(json[0] as string) as ProfileReport;

  assert.equal(status, 0);
  assert.equal(documented.file, "drop.hex");
  assert.equal(report.file, HEX);
  assert.equal(report.loadVa, documented.loadVa);
  assert.equal(report.samples, documented.samples);
  assert.equal(report.period, documented.period);
  assert.equal(report.mappedSamples, documented.mappedSamples);
  assert.equal(report.mappedPeriod, documented.mappedPeriod);
  assert.equal(report.unmappedSamples, documented.unmappedSamples);
  assert.equal(report.unmappedPeriod, documented.unmappedPeriod);
  assert.deepEqual(report.unmappedIps, documented.unmappedIps);
  const withoutFile = (line: HotLine) => ({ ...line, file: "" });
  assert.equal(report.hotLines[0]?.file, HEX, "the report names the file it was given");
  assert.deepEqual(
    report.hotLines.slice(0, documented.hotLines.length).map(withoutFile),
    documented.hotLines.map(withoutFile),
  );
  assert.deepEqual(report.hotRanges, documented.hotRanges);
  assert.deepEqual(report.listing, documented.listing);
  assert.deepEqual(report.limits, documented.limits);
});

test("the profiler reads the byte map and never a decoder", () => {
  for (const path of ["src/profile/perf-script.ts", "src/profile/sample-map.ts"]) {
    const text = readFileSync(join(ROOT, path), "utf8");
    assert.equal(/(decode-x64|oracle-x64)/.test(text), false, path + " imports a decoder");
  }
});
