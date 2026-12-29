/**
 * Differential parity for the project CLI: the Node build and the `scriptc --strict`
 * binary must agree on every payload and exit status across a whole project flow.
 *
 * Each transcript runs in its own directory with identical content, so the only thing
 * that could differ is the tool itself. The directory name is normalized out.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT } from "./harness.ts";

const LEAF: string = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

/**
 * A caller that reads one byte of its input through `core/memchr`: `mov edx, 10`, a
 * `call rel32` to the placement at 4224, and `ret`. The call ends at 4106, so its
 * displacement is 4224 - 4106 = 118 = 0x76.
 */
const CALLER: string = "ba 0a 00 00 00 e8 76 00 00 00 c3";

/**
 * A caller that tail-calls `core/memchr` at 4224 from 4096: `mov edx, 10`, then
 * `jmp rel32`. The jump ends at 4106, so its displacement is 4224 - 4106 = 118 = 0x76.
 */
const TAIL_CALLER: string = "ba 0a 00 00 00 e9 76 00 00 00";

/** More bytes than the 64-byte range `b` in the second project holds. */
const OVER_CAPACITY: string = "90".repeat(80);

type Step = { args: (dir: string) => string[] };

const STEPS: Step[] = [
  { args: (dir) => ["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF] },
  { args: (dir) => ["observe", "--project", dir] },
  { args: (dir) => ["observe", "--project", dir, "--range", "leaf_sum"] },
  { args: (dir) => ["observe", "--project", dir, "--range", "leaf_sum", "--flow"] },
  { args: (dir) => ["observe", "--project", dir, "--range", "leaf_missing"] },
  { args: (dir) => ["receipt", "--project", dir] },
  { args: (dir) => ["test", "--project", dir] },
  { args: (dir) => ["revisions", "--project", dir] },
  {
    args: (dir) => [
      "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13",
      "--expected", "48 01 c8", "--new", "48 01 d0",
    ],
  },
  {
    args: (dir) => [
      "edit", "--project", dir, "--range", "leaf_sum", "--offset", "2",
      "--expected", "48 85 f6", "--new", "0f 05 90",
    ],
  },
  // A proposed length change on a range: the JSON report, the text form with its diff and
  // its suggested command, and a refusal for an offset inside an instruction.
  {
    args: (dir) => [
      "offset", "propose", "--project", dir, "--range", "leaf_sum", "--at", "2",
      "--expected", "48 85 f6", "--new", "48 85 f6 90", "--json",
    ],
  },
  {
    args: (dir) => [
      "offset", "propose", "--project", dir, "--range", "leaf_sum", "--at", "2",
      "--expected", "48 85 f6", "--new", "48 85 f6 90",
    ],
  },
  {
    args: (dir) => [
      "offset", "propose", "--project", dir, "--range", "leaf_sum", "--at", "3",
      "--expected", "85 f6", "--new", "90 90",
    ],
  },
  { args: (dir) => ["observe", "--project", dir] },
  { args: (dir) => ["receipt", "--project", dir] },
  { args: (dir) => ["test", "--project", dir] },
  // A second range starts with no used bytes: the edit is refused, and the empty range's
  // trap padding is checked rather than skipped.
  { args: (dir) => ["create", join(dir, "two"), "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF] },
  {
    args: (dir) => [
      "edit", "--project", join(dir, "two"), "--range", "b", "--offset", "0",
      "--expected", "cc cc cc", "--new", "0f 05 c3",
    ],
  },
  { args: (dir) => ["test", "--project", join(dir, "two")] },
  // A range that starts empty takes its bytes and its used length from a write, and the
  // range table the project published with it is what `observe`, `test`, and `receipt`
  // read afterwards.
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "b", "--leaf-hex", LEAF] },
  { args: (dir) => ["observe", "--project", join(dir, "two"), "--range", "b"] },
  { args: (dir) => ["test", "--project", join(dir, "two")] },
  { args: (dir) => ["receipt", "--project", join(dir, "two")] },
  // A shorter leaf over the same range moves the used length down and refills the slack.
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "b", "--leaf-hex", "31 c0 c3"] },
  { args: (dir) => ["observe", "--project", join(dir, "two"), "--range", "b"] },
  // Refusals: bytes past the capacity, two sources for the bytes, and no source at all.
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "b", "--leaf-hex", OVER_CAPACITY] },
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "b", "--leaf-hex", LEAF, "--leaf-file", "test/fixtures/perf/drop.hex"] },
  // A framed leaf file, with rulers and comments, is read and applied.
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "b", "--leaf-file", "catalog/core/x86_64/fnv1a_64@0.0.0/x86_64/code.hex"] },
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "b"] },
  { args: (dir) => ["write", "--project", join(dir, "two"), "--range", "leaf_missing", "--leaf-hex", LEAF] },
  // A starting image: static PIE ELF64 with pinned envelope at 0x1000 and leaf_main at 0x1100.
  { args: (dir) => ["create", join(dir, "image"), "--template", "elf64-pie"] },
  { args: (dir) => ["observe", "--project", join(dir, "image")] },
  { args: (dir) => ["verify-elf", "--elf", join(dir, "image", "app"), "--project", join(dir, "image")] },
  { args: (dir) => ["write", "--project", join(dir, "image"), "--range", "leaf_main", "--leaf-hex", LEAF] },
  { args: (dir) => ["verify-elf", "--elf", join(dir, "image", "app"), "--project", join(dir, "image")] },
  { args: (dir) => ["receipt", "--project", join(dir, "image")] },
  // Linux AArch64 static PIE template: create, verify-elf, write, verify-elf, receipt.
  { args: (dir) => ["create", join(dir, "image-arm64"), "--template", "elf64-pie-arm64"] },
  { args: (dir) => ["verify-elf", "--elf", join(dir, "image-arm64", "app"), "--project", join(dir, "image-arm64")] },
  { args: (dir) => ["receipt", "--project", join(dir, "image-arm64")] },
  // A catalog placement: the bundle's bytes go into a range, the project and the receipt
  // record the bundle, and a caller in another range may then call it.
  { args: (dir) => ["create", join(dir, "placed"), "--range", "call:4096:128", "--range", "memchr:4224:128", "--leaf", "31 c0 c3"] },
  { args: (dir) => ["catalog", "place", "--project", join(dir, "placed"), "--bundle", "catalog/core/x86_64/memchr@0.0.0", "--range", "memchr"] },
  { args: (dir) => ["test", "--project", join(dir, "placed")] },
  { args: (dir) => ["observe", "--project", join(dir, "placed"), "--range", "memchr"] },
  { args: (dir) => ["receipt", "--project", join(dir, "placed")] },
  { args: (dir) => ["write", "--project", join(dir, "placed"), "--range", "call", "--leaf-hex", CALLER] },
  { args: (dir) => ["test", "--project", join(dir, "placed")] },
  { args: (dir) => ["write", "--project", join(dir, "placed"), "--range", "call", "--leaf-hex", TAIL_CALLER] },
  { args: (dir) => ["test", "--project", join(dir, "placed")] },
  { args: (dir) => ["catalog", "place", "--project", join(dir, "placed"), "--bundle", "catalog/core/x86_64/strlen@0.0.0", "--range", "memchr"] },
  { args: (dir) => ["catalog", "place", "--project", join(dir, "placed"), "--bundle", "catalog/core/x86_64/memchr@0.0.0"] },
  { args: (dir) => ["catalog", "verify", "--dir", "catalog/core/x86_64/strlen@0.0.0"] },
  { args: () => ["catalog", "verify", "--dir", "catalog/core/nope@0.0.0"] },
  { args: (dir) => ["create", join(dir, "unknown"), "--template", "no-such-image"] },
  { args: (dir) => ["create", join(dir, "mod"), "--abi", "zerolang-module-v1", "--range", "ocean:4096:8192", "--leaf", "0f 28 c0 c3"] },
  { args: (dir) => ["test", "--project", join(dir, "mod")] },
  { args: (dir) => ["receipt", "--project", join(dir, "mod")] },
  { args: (dir) => ["create", join(dir, "badabi"), "--abi", "no-such-abi", "--range", "r:0:64", "--leaf", "31 c0 c3"] },
  { args: () => ["--version", "--json"] },
  { args: () => ["--help", "--json"] },
  { args: () => ["frobnicate"] },
  { args: (dir) => ["observe", "--project", join(dir, "missing")] },
  { args: (dir) => ["pack", "--file", "catalog/core/x86_64/fnv1a_64@0.0.0/x86_64/code.hex", "--out", join(dir, "fnv1a.bin")] },
  { args: (dir) => ["pack", "--file", "catalog/core/x86_64/fnv1a_64@0.0.0/x86_64/code.hex", "--out", join(dir, "fnv1a-x.bin"), "--executable"] },
  { args: () => ["pack"] },
  { args: (dir) => ["create", join(dir, "wasm-over"), "--target", "wasm32-core", "--range", "fn0:0:257", "--leaf", "00 0f"] },
  { args: (dir) => ["create", join(dir, "wasm-core"), "--target", "wasm32-core", "--range", "fn0:0:256", "--leaf", "00 0f"] },
  { args: (dir) => ["create", join(dir, "wasm-tpl-core"), "--template", "wasm32-core"] },
  { args: (dir) => ["create", join(dir, "wasm-tpl-wasi"), "--template", "wasm32-wasi"] },
  { args: (dir) => ["create", join(dir, "wasm-tpl-browser"), "--template", "wasm32-browser"] },
  { args: (dir) => ["create", join(dir, "wasm-tpl-mismatch"), "--template", "wasm32-wasi", "--target", "wasm32-browser"] },
  { args: (dir) => ["create", join(dir, "wasm-bad"), "--target", "no-such-target", "--range", "fn0:0:64", "--leaf", "00 0f"] },
  // Linux AArch64 project flow: create, observe --flow, write, and receipt.
  { args: (dir) => ["create", join(dir, "arm64"), "--target", "linux-aarch64", "--range", "leaf_main:0:128", "--leaf", "e0 03 01 aa c0 03 5f d6"] },
  { args: (dir) => ["observe", "--project", join(dir, "arm64"), "--range", "leaf_main", "--flow"] },
  { args: (dir) => ["write", "--project", join(dir, "arm64"), "--range", "leaf_main", "--leaf-hex", "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6"] },
  { args: (dir) => ["receipt", "--project", join(dir, "arm64")] },
  // Coverage CLI usage, empty-directory merge refusal, and AArch64 report parity.
  { args: () => ["coverage"] },
  { args: () => ["coverage", "merge"] },
  { args: () => ["coverage", "report"] },
  { args: (dir) => ["coverage", "merge", "--project", dir, "--counters", join(dir, "missing.covraw.json"), "-o", join(dir, "out.covraw.json")] },
  { args: (dir) => ["new", join(dir, "arm64-cov"), "--template", "elf64-pie-arm64", "--leaf", "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6"] },
  { args: (dir) => ["test", "--project", join(dir, "arm64-cov"), "--coverage", "--coverage-dir", join(dir, "arm64-cov-out")] },
  { args: (dir) => ["coverage", "report", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--format", "json"] },
  { args: (dir) => ["coverage", "report", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--format", "summary"] },
  // Linux x86_64 leaf coverage parity via guest-exec --coverage.
  { args: (dir) => ["test", "--project", dir, "--coverage", "--coverage-dir", join(dir, "x64-cov-out")] },
  { args: (dir) => ["coverage", "report", "--project", dir, "--counters", join(dir, "x64-cov-out"), "--format", "json"] },
  // Annotated hex view and LCOV export parity.
  { args: (dir) => ["coverage", "show", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out")] },
  { args: (dir) => ["coverage", "show", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--only-uncovered"] },
  { args: (dir) => ["coverage", "export", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--format", "lcov", "--listing-dir", join(dir, "arm64-listings"), "-o", join(dir, "arm64-tested.info")] },
  // CI --min gate pass and fail parity.
  { args: (dir) => ["coverage", "report", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--min", "90", "--min-branches", "66.66"] },
  { args: (dir) => ["coverage", "report", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--min-branches", "66.67"] },
  // Cobertura XML export parity.
  { args: (dir) => ["coverage", "export", "--project", join(dir, "arm64-cov"), "--counters", join(dir, "arm64-cov-out"), "--format", "cobertura", "-o", join(dir, "arm64-cobertura.xml")] },
  // Promoted hex-index commands (index, search, slice) and --scope check output parity.
  { args: () => ["index", "--file", "examples/wc/src/x86_64/wc.hex"] },
  { args: () => ["index", "--file", "examples/wc/src/x86_64/wc.hex", "--raw"] },
  { args: () => ["index", "--file", "examples/wc/src/x86_64/wc.hex", "--raw", "--limit", "3"] },
  { args: () => ["index", "--file", "examples/wc/src/x86_64/wc.hex", "--limit", "3"] },
  { args: () => ["search", "--file", "examples/wc/src/x86_64/wc.hex", "--mnemonic", "call", "--raw"] },
  { args: () => ["search", "--file", "examples/wc/src/x86_64/wc.hex", "--label", "print_one"] },
  { args: () => ["slice", "--file", "examples/wc/src/x86_64/wc.hex", "--routine", "put_num", "--raw"] },
  { args: () => ["lint-offsets", "--file", "examples/wc/src/x86_64/wc.hex", "--scope", "print_one"] },
  { args: () => ["lint", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--scope", "lines:1..5"] },
  // Compact single-line summary JSON parity (--compact).
  { args: () => ["verify-leaf", "--hex", LEAF, "--compact"] },
  { args: () => ["verify-leaf", "--hex", "0f 05 c3", "--compact"] },
  { args: (dir) => ["verify", "--project", join(dir, "image"), "--compact"] },
  { args: () => ["run-leaf", "--code-hex", "31c0c3", "--stdin-hex", "", "--compact"] },
  { args: (dir) => ["run-elf", "--elf", join(dir, "image", "app"), "--project", join(dir, "image"), "--stdin-hex", "616263", "--compact"] },
  { args: () => ["lint", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--compact"] },
  { args: () => ["lint-offsets", "--file", "examples/wc/src/x86_64/wc.hex", "--compact"] },
  { args: () => ["verify-leaf", "--hex", LEAF, "--scope", "0x0..0x6", "--compact"] },
  { args: () => ["lint", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--scope", "lines:1..5", "--compact"] },
  { args: () => ["lint-offsets", "--file", "examples/wc/src/x86_64/wc.hex", "--scope", "print_one", "--compact"] },
  { args: () => ["run-leaf", "--code-hex", "31c0c3", "--break-offset", "0", "--compact"] },
  { args: (dir) => ["create", join(dir, "compact-proj"), "--range", "entry:4096:64", "--leaf", "31 c0 c3", "--compact"] },
  { args: (dir) => ["test", "--project", join(dir, "compact-proj"), "--compact"] },
  { args: (dir) => ["receipt", "--project", join(dir, "compact-proj"), "--compact"] },
  { args: (dir) => ["test", "--project", join(dir, "compact-proj"), "--coverage", "--compact"] },
  { args: () => ["run-leaf", "--code-hex", "31c0c3", "--case", "=0", "--case", "61=0", "--compact"] },
  { args: () => ["run-leaf", "--code-hex", "31c0c3", "--case", "6g=6", "--compact"] },
  { args: () => ["run-leaf", "--code-hex", "31c0c3", "--case", "-1=255", "--compact"] },
  { args: () => ["catalog", "search", "--q", "fnv", "--target", "linux-x86_64", "--compact"] },
  { args: () => ["catalog", "show", "--id", "core/fnv1a_64@0.0.0", "--compact"] },
  { args: () => ["catalog", "search", "--q", "fnv", "--target", "linux-x86_64", "--no-compact"] },
  { args: () => ["catalog", "show", "--id", "core/fnv1a_64@0.0.0", "--no-compact"] },
  { args: () => ["verify-leaf", "--hex", LEAF, "--no-compact"] },
  { args: () => ["verify-leaf", "--hex", LEAF, "--compact", "--no-compact"] },
  { args: () => ["fmt", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--check", "--compact"] },
  { args: () => ["offset", "propose", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "linux-aarch64", "--at", "0x0c", "--expected", "7f 28 00 71", "--new", "1f 20 03 d5 7f 28 00 71", "--compact"] },
  { args: (dir) => ["audit", "--project", join(dir, "compact-proj"), "--compact"] },
  { args: (dir) => ["revisions", "--project", join(dir, "compact-proj"), "--compact"] },
  { args: () => ["create", "--help"] },
  { args: () => ["create", "--help", "--json"] },
  { args: () => ["catalog", "place", "--help"] },
  { args: () => ["help", "run-leaf"] },
  { args: () => ["help", "frobnicate"] },
  { args: () => ["skills", "list", "--help"] },
  { args: () => ["coverage", "report", "--help"] },
  { args: () => ["trace", "--help", "--json"] },
  { args: () => ["run-elf", "--help", "--json"] },
];

type Transcript = { status: number; stdout: string; stderr: string; dir: string };

function run(command: { file: string; prefix: string[] }, args: string[]): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(command.file, [...command.prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: result.status ?? -1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

function transcript(command: { file: string; prefix: string[] }): Transcript[] {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-parity-"));
  const out: Transcript[] = [];
  for (const step of STEPS) {
    const result = run(command, step.args(dir));
    out.push({ status: result.status, stdout: result.stdout.split(dir).join("<dir>"), stderr: result.stderr.split(dir).join("<dir>"), dir });
  }
  return out;
}

const node = transcript({ file: process.execPath, prefix: ["src/cli.ts"] });
const binary = transcript({ file: join(ROOT, "dist/zero"), prefix: [] });

const mismatches: { index: number; field: string; node: string; binary: string }[] = [];
for (let index = 0; index < STEPS.length; index++) {
  const left = node[index] as Transcript;
  const right = binary[index] as Transcript;
  if (left.status !== right.status) {
    mismatches.push({ index, field: "status", node: String(left.status), binary: String(right.status) });
  }
  if (left.stdout !== right.stdout) {
    mismatches.push({ index, field: "stdout", node: left.stdout, binary: right.stdout });
  }
  if (left.stderr !== right.stderr) {
    mismatches.push({ index, field: "stderr", node: left.stderr, binary: right.stderr });
  }
}

if (mismatches.length > 0) {
  const first = mismatches[0] as { index: number; field: string };
  console.error(
    JSON.stringify({ ok: false, cases: STEPS.length, mismatched: mismatches.length, first }, null, 2),
  );
  process.exitCode = 1;
} else {
  console.log(JSON.stringify({ ok: true, cases: STEPS.length, mismatched: 0 }, null, 2));
}
