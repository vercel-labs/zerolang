/**
 * Hidden oracles, workspace fixture setup, and deliverable verifiers for
 * `bench/gate-eval/` (Gates 1-4: author, edit, build).
 *
 * Kept strictly separate from `runner.ts` and never exposed to agent prompts.
 */
import { spawnSync } from "node:child_process";
import {
  closeSync,
  constants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";

import { DEFAULT_LIMITS, runGuest } from "../../src/host/guest-exec.ts";
import { loadProject, usedBytes } from "../../src/project/project.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";

const THIS_DIR = dirname(new URL(import.meta.url).pathname);
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const CLI_PATH = join(REPO_ROOT, "src", "cli.ts");

export type GateTask = {
  readonly id: string;
  readonly name: string;
  readonly gate: 1 | 2 | 3 | 4;
  readonly kind: "author" | "edit" | "build";
  readonly target: "linux-x86_64" | "linux-aarch64" | "wasm32-core" | "wasm64-core";
  readonly profile: string;
  readonly deliverable: string;
  readonly fixture: string | null;
  readonly intent: string;
};

export type OracleEvaluation = {
  readonly verified: boolean;
  readonly passed: number;
  readonly failed: number;
  readonly total: number;
  readonly hostUnavailable: boolean;
  readonly authoredBytes: number;
  readonly catalogBytes: number;
  readonly outsideSpanMutations: number;
  readonly detail: string;
};

function toU64(n: number | bigint): bigint {
  return BigInt.asUintN(64, typeof n === "bigint" ? n : BigInt(n));
}

function isHostUnavailableError(code: string): boolean {
  return (
    code === "guest-exec-missing" ||
    code === "host-unavailable" ||
    code === "guest-build" ||
    code === "guest-spawn" ||
    code === "missing-helper" ||
    code === "helper-missing"
  );
}

function runZeroInternal(
  args: readonly string[],
  cwd: string,
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 60_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

const STARTER_LOWER_BUG_HEX = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 48 85 f6             ; test rsi, rsi",
  "0005: 74 19                ; jz done",
  "0007: 31 d2                ; xor edx, edx",
  "; loop:",
  "0009: 0f b6 0c 17          ; movzx ecx, byte [rdi + rdx]",
  "000d: 80 e9 61             ; sub cl, 0x61",
  "0010: 80 f9 18             ; cmp cl, 24 ; bug: misses 'z' (0x7a)",
  "0013: 77 03                ; ja next",
  "0015: 48 ff c0             ; inc rax",
  "; next:",
  "0018: 48 ff c2             ; inc rdx",
  "001b: 48 39 f2             ; cmp rdx, rsi",
  "001e: 72 e9                ; jb loop",
  "; done:",
  "0020: c3                   ; ret",
  "",
].join("\n");

const STARTER_LOWER_OK_HEX = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 48 85 f6             ; test rsi, rsi",
  "0005: 74 19                ; jz done",
  "0007: 31 d2                ; xor edx, edx",
  "; loop:",
  "0009: 0f b6 0c 17          ; movzx ecx, byte [rdi + rdx]",
  "000d: 80 e9 61             ; sub cl, 0x61",
  "0010: 80 f9 19             ; cmp cl, 25 ; 'a'..'z'",
  "0013: 77 03                ; ja next",
  "0015: 48 ff c0             ; inc rax",
  "; next:",
  "0018: 48 ff c2             ; inc rdx",
  "001b: 48 39 f2             ; cmp rdx, rsi",
  "001e: 72 e9                ; jb loop",
  "; done:",
  "0020: c3                   ; ret",
  "",
].join("\n");

const STARTER_LOWER_INTENT = [
  "# Intent",
  "",
  "Count ASCII lowercase letters in [rdi, rdi + rsi) and print the decimal count.",
  "",
].join("\n");

const STARTER_LOWER_TESTS = JSON.stringify(
  {
    cases: [
      { name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 },
      { name: "abc", stdin_hex: "616263", stdout: "3\n", exit: 0 },
      { name: "mixed", stdin_hex: "61316241", stdout: "2\n", exit: 0 },
    ],
  },
  null,
  2,
);

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;

function assertNotSymlink(targetPath: string): void {
  try {
    if (lstatSync(targetPath).isSymbolicLink()) {
      throw new Error(`Refusing to follow symlink: ${targetPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return;
    throw err;
  }
}

function writeFileNoFollow(filePath: string, data: string | Buffer): void {
  assertNotSymlink(filePath);
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | O_NOFOLLOW_FLAG;
  const fd = openSync(filePath, flags, 0o600);
  try {
    writeFileSync(fd, data);
  } finally {
    closeSync(fd);
  }
}

function copyDirNoFollow(srcDir: string, dstDir: string): void {
  assertNotSymlink(dstDir);
  mkdirSync(dstDir, { recursive: true, mode: 0o700 });
  const entries = readdirSync(srcDir).sort();
  for (let i = 0; i < entries.length; i++) {
    const name = entries[i] as string;
    const srcPath = join(srcDir, name);
    const dstPath = join(dstDir, name);
    const st = lstatSync(srcPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to copy symlink fixture: ${srcPath}`);
    }
    if (st.isDirectory()) {
      copyDirNoFollow(srcPath, dstPath);
    } else if (st.isFile() && statSync(srcPath).isFile()) {
      writeFileNoFollow(dstPath, readFileSync(srcPath));
    }
  }
}

/** Sets up the task's starting files inside an isolated session workspace. */
export function prepareTaskWorkspace(task: GateTask, workDir: string): void {
  assertNotSymlink(workDir);
  mkdirSync(workDir, { recursive: true, mode: 0o700 });

  if (task.fixture === "pie-count-lower-bug" || task.fixture === "pie-count-lower-ok") {
    const leafHex =
      task.fixture === "pie-count-lower-bug" ? STARTER_LOWER_BUG_HEX : STARTER_LOWER_OK_HEX;
    const leafFile = join(workDir, "leaf.hex");
    const intentFile = join(workDir, "_init_intent.md");
    const testsFile = join(workDir, "_init_tests.json");
    writeFileNoFollow(leafFile, leafHex);
    writeFileNoFollow(intentFile, STARTER_LOWER_INTENT);
    writeFileNoFollow(testsFile, STARTER_LOWER_TESTS + "\n");

    const projDir = join(workDir, "proj");
    assertNotSymlink(projDir);
    const mk = runZeroInternal(["new", projDir, "--template", "elf64-pie"], workDir);
    if (mk.status !== 0) {
      throw new Error(`prepareTaskWorkspace(${task.id}): zero new failed: ${mk.stdout} ${mk.stderr}`);
    }
    const wr = runZeroInternal(
      [
        "write",
        "--project",
        projDir,
        "--range",
        "leaf_main",
        "--leaf-file",
        leafFile,
        "--intent-file",
        intentFile,
        "--tests-file",
        testsFile,
      ],
      workDir,
    );
    if (wr.status !== 0) {
      throw new Error(`prepareTaskWorkspace(${task.id}): zero write failed: ${wr.stdout} ${wr.stderr}`);
    }
    return;
  }

  if (task.fixture === "examples/nl/src/x86_64/nl.hex") {
    writeFileNoFollow(join(workDir, "nl.hex"), readFileSync(join(REPO_ROOT, task.fixture)));
    return;
  }

  if (task.fixture === "examples/wc/src/x86_64/wc.hex") {
    writeFileNoFollow(join(workDir, "wc.hex"), readFileSync(join(REPO_ROOT, task.fixture)));
    return;
  }

  if (task.fixture === "catalog-bundle-split-eq") {
    const dest = join(workDir, "catalog", "cli", "opt_split_eq@0.0.0");
    assertNotSymlink(join(workDir, "catalog"));
    assertNotSymlink(join(workDir, "catalog", "cli"));
    mkdirSync(dirname(dest), { recursive: true, mode: 0o700 });
    const sharedSrc = join(REPO_ROOT, "catalog", "cli", "opt_split_eq@0.0.0");
    if (existsSync(sharedSrc)) {
      copyDirNoFollow(sharedSrc, dest);
    }
    copyDirNoFollow(join(REPO_ROOT, "catalog", "cli", "x86_64", "opt_split_eq@0.0.0"), dest);
  }
}

function refCountDigits(buf: Uint8Array): bigint {
  let c = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i] as number;
    if (b >= 0x30 && b <= 0x39) c += 1;
  }
  return toU64(c);
}

function refXorIndex(buf: Uint8Array): bigint {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) {
    acc ^= (buf[i] as number) ^ (i & 0xff);
  }
  return toU64(acc);
}

function refCountNewlines(buf: Uint8Array): bigint {
  let c = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) c += 1;
  }
  return toU64(c);
}

function refCountLower(buf: Uint8Array): bigint {
  let c = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i] as number;
    if (b >= 0x61 && b <= 0x7a) c += 1;
  }
  return toU64(c);
}

function refCountLowerNoX(buf: Uint8Array): bigint {
  let c = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i] as number;
    if (b >= 0x61 && b <= 0x7a && b !== 0x78) c += 1;
  }
  return toU64(c);
}

function refFnv1a32(buf: Uint8Array): bigint {
  let h = 0x811c9dc5;
  for (let i = 0; i < buf.length; i++) {
    h ^= buf[i] as number;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return BigInt(h >>> 0);
}

function refSplitEqPlus1(buf: Uint8Array): bigint {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x3d) return toU64(i + 1);
  }
  return 0n;
}

type LeafVector = { readonly stdinHex: string; readonly expectedU64: bigint };

function leafVectorsFor(taskId: string): LeafVector[] {
  if (taskId === "G1-A01") {
    const inputs = ["", "0", "9", "/", ":", "0123456789", "a0b9c/d:e", "abcXYZ!@#", "0000000000000000"];
    return inputs.map((s) => {
      const b = Buffer.from(s, "utf8");
      return { stdinHex: b.toString("hex"), expectedU64: refCountDigits(b) };
    });
  }
  if (taskId === "G1-A02") {
    const hexes = ["", "00", "ff", "01020304", "616263646566", "ffeeddccbbaa99887766554433221100", "000102030405060708090a"];
    return hexes.map((h) => {
      const b = Buffer.from(h, "hex");
      return { stdinHex: h, expectedU64: refXorIndex(b) };
    });
  }
  if (taskId === "G1-A03") {
    const inputs = ["", "\n", "\n\n\n", "hello", "a\nb\nc\n", "\r\n\r\n", "no newline here 1234567890"];
    return inputs.map((s) => {
      const b = Buffer.from(s, "utf8");
      return { stdinHex: b.toString("hex"), expectedU64: refCountNewlines(b) };
    });
  }
  if (taskId === "G2-E01") {
    const inputs = ["", "z", "a", "az", "abcdefghijklmnopqrstuvwxyz", "`{AZ09", "xyzXYZzzz"];
    return inputs.map((s) => {
      const b = Buffer.from(s, "utf8");
      return { stdinHex: b.toString("hex"), expectedU64: refCountLower(b) };
    });
  }
  if (taskId === "G3-E02") {
    const inputs = ["", "x", "xxx", "axb", "xyz", "abcdefghijklmnopqrstuvwxyz", "wxyzWXYZ", "a1b2c3"];
    return inputs.map((s) => {
      const b = Buffer.from(s, "utf8");
      return { stdinHex: b.toString("hex"), expectedU64: refCountLowerNoX(b) };
    });
  }
  if (taskId === "G4-B01") {
    const inputs = ["", "a", "foobar", "zerolang", "0123456789abcdef", "\x00\xff\x80\x7f"];
    return inputs.map((s) => {
      const b = Buffer.from(s, "latin1");
      return { stdinHex: b.toString("hex"), expectedU64: refFnv1a32(b) };
    });
  }
  if (taskId === "G4-B02") {
    const inputs = ["", "=", "a=", "=a", "abc", "KEY=VAL", "--flag=1=2", "0123456789abcdef="];
    return inputs.map((s) => {
      const b = Buffer.from(s, "utf8");
      return { stdinHex: b.toString("hex"), expectedU64: refSplitEqPlus1(b) };
    });
  }
  return [];
}

function runLeafVectors(
  task: GateTask,
  codeBytes: readonly number[],
  vectors: readonly LeafVector[],
): { passed: number; failed: number; hostUnavailable: boolean } {
  const code = Uint8Array.from(codeBytes);
  let passed = 0;
  let failed = 0;
  for (let i = 0; i < vectors.length; i++) {
    const v = vectors[i] as LeafVector;
    const reply = runGuest({
      code,
      stdin: Buffer.from(v.stdinHex, "hex"),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: false,
      targetArch: task.target,
      profileId: task.profile,
    });
    if (reply.error !== "") {
      if (isHostUnavailableError(reply.error)) {
        return { passed, failed, hostUnavailable: true };
      }
      failed += 1;
      continue;
    }
    if (reply.run.ok && reply.run.outcome === "returned") {
      const actual = toU64(BigInt(reply.run.resultDec));
      if (actual === v.expectedU64) passed += 1;
      else failed += 1;
    } else {
      failed += 1;
    }
  }
  return { passed, failed, hostUnavailable: false };
}

function countMutationsOutsideRanges(
  baselineBytes: readonly number[],
  editedBytes: readonly number[],
  allowedRanges: readonly [number, number][],
): number {
  const len = Math.max(baselineBytes.length, editedBytes.length);
  let count = 0;
  for (let i = 0; i < len; i++) {
    const inAllowed = allowedRanges.some(([start, end]) => i >= start && i < end);
    if (inAllowed) continue;
    if (baselineBytes[i] !== editedBytes[i]) {
      count += 1;
    }
  }
  return count;
}

function evaluateStandaloneHexEdit(
  task: GateTask,
  workDir: string,
): OracleEvaluation {
  const isNl = task.id === "G2-E02";
  const hexName = isNl ? "nl.hex" : "wc.hex";
  const binName = isNl ? "nl" : "wc";
  const hexPath = join(workDir, hexName);
  const binPath = join(workDir, binName);
  const refPath = join(REPO_ROOT, task.fixture as string);

  if (!existsSync(hexPath)) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `missing ${hexName}`,
    };
  }

  const lint = runZeroInternal(["lint-offsets", "--file", hexPath], workDir);
  if (lint.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `lint-offsets failed: ${lint.stdout.slice(0, 240)}`,
    };
  }

  const parsedEdited = parseHexInput(readFileSync(hexPath, "utf8"));
  const parsedBase = parseHexInput(readFileSync(refPath, "utf8"));
  if (!parsedEdited.ok || !parsedBase.ok) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: "hex parse failed",
    };
  }

  // Allowed byte ranges:
  // nl.hex: emit_nl_line [0x03dc, 0x0516), bad_arg [0x0571, 0x0582)
  // wc.hex: print_one [0x04be, 0x0534), put_num [0x0534, 0x0584)
  const allowedRanges: readonly [number, number][] = isNl
    ? [
        [0x03dc, 0x0516],
        [0x0571, 0x0582],
      ]
    : [
        [0x04be, 0x0534],
        [0x0534, 0x0584],
      ];

  const outsideSpanMutations = countMutationsOutsideRanges(
    parsedBase.bytes,
    parsedEdited.bytes,
    allowedRanges,
  );

  // Pack cleanly if agent forgot or verify packed binary matches hex bytes
  const packOut = join(workDir, `_oracle_${binName}`);
  const pack = runZeroInternal(["pack", "--file", hexPath, "--out", packOut, "--executable"], workDir);
  if (pack.status !== 0 || !existsSync(binPath)) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: parsedEdited.bytes.length,
      catalogBytes: 0,
      outsideSpanMutations,
      detail: !existsSync(binPath) ? `missing packed executable ./${binName}` : "pack failed",
    };
  }

  const packedMatches = readFileSync(binPath).equals(readFileSync(packOut));
  if (!packedMatches) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: parsedEdited.bytes.length,
      catalogBytes: 0,
      outsideSpanMutations,
      detail: `./${binName} bytes disagree with ${hexName}`,
    };
  }

  type ElfCase = { argv: string[]; stdin: string; expectedExit: number; expectedStdout: string | null };
  const cases: ElfCase[] = isNl
    ? [
        {
          argv: [],
          stdin: "alpha\n\nbeta\n",
          expectedExit: 0,
          expectedStdout: "000001\talpha\n       \n000002\tbeta\n",
        },
        {
          argv: [],
          stdin: "one\ntwo\nthree\n",
          expectedExit: 0,
          expectedStdout: "000001\tone\n000002\ttwo\n000003\tthree\n",
        },
        {
          argv: ["-v", "bad"],
          stdin: "",
          expectedExit: 2,
          expectedStdout: null,
        },
      ]
    : [
        { argv: [], stdin: "", expectedExit: 0, expectedStdout: "0\t0\t0\n" },
        { argv: [], stdin: "a\n", expectedExit: 0, expectedStdout: "1\t1\t2\n" },
        { argv: [], stdin: "hello world\nfoo\n", expectedExit: 0, expectedStdout: "02\t03\t16\n" },
        {
          argv: [],
          stdin:
            "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen\n",
          expectedExit: 0,
          expectedStdout: "001\t017\t107\n",
        },
      ];

  let passed = 0;
  let failed = 0;
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i] as ElfCase;
    const args = [
      "run-elf",
      "--unverified",
      "--elf",
      binPath,
      "--stack-bytes",
      "262144",
      "--stdin-hex",
      Buffer.from(c.stdin, "utf8").toString("hex"),
    ];
    for (const a of c.argv) {
      args.push("--argv", a);
    }
    const run = runZeroInternal(args, workDir);
    if (run.stdout.trim().length === 0) {
      failed += 1;
      continue;
    }
    try {
      const parsed = JSON.parse(run.stdout) as {
        ok?: boolean;
        code?: string;
        exit?: number;
        stdout?: string;
      };
      if (parsed.code !== undefined && isHostUnavailableError(parsed.code)) {
        return {
          verified: true,
          passed,
          failed,
          total: cases.length,
          hostUnavailable: true,
          authoredBytes: parsedEdited.bytes.length,
          catalogBytes: 0,
          outsideSpanMutations,
          detail: parsed.code,
        };
      }
      const actualStdout = Buffer.from(String(parsed.stdout ?? ""), "hex").toString("utf8");
      const exitOk = parsed.exit === c.expectedExit;
      const outOk = c.expectedStdout === null || actualStdout === c.expectedStdout;
      if (exitOk && outOk) passed += 1;
      else failed += 1;
    } catch {
      failed += 1;
    }
  }

  return {
    verified: outsideSpanMutations === 0,
    passed,
    failed,
    total: cases.length,
    hostUnavailable: false,
    authoredBytes: parsedEdited.bytes.length,
    catalogBytes: 0,
    outsideSpanMutations,
    detail:
      outsideSpanMutations > 0
        ? `${String(outsideSpanMutations)} byte(s) modified outside target routines`
        : failed === 0
          ? "ok"
          : `${String(failed)}/${String(cases.length)} hidden vectors failed`,
  };
}

function evaluateProjectTask(task: GateTask, workDir: string): OracleEvaluation {
  const projDir = join(workDir, task.deliverable);
  if (!existsSync(projDir)) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `missing project dir ./${task.deliverable}`,
    };
  }

  const ver = runZeroInternal(["verify", "--project", projDir], workDir);
  if (ver.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `zero verify failed: ${ver.stdout.slice(0, 240)}`,
    };
  }

  const rec = runZeroInternal(["receipt", "--project", projDir], workDir);
  if (rec.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `zero receipt failed: ${rec.stdout.slice(0, 240)}`,
    };
  }

  const tst = runZeroInternal(["test", "--project", projDir], workDir);
  if (tst.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `zero test failed: ${tst.stdout.slice(0, 240)}`,
    };
  }

  const loaded = loadProject(projDir);
  if (!loaded.ok) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: loaded.message,
    };
  }

  const project = loaded.project;
  const appBytes = project.app;
  let authoredBytes = 0;
  let catalogBytes = 0;
  for (let i = 0; i < project.file.ranges.length; i++) {
    const r = project.file.ranges[i]!;
    const used = r.used_length;
    if (r.catalog !== undefined) catalogBytes += used;
    else authoredBytes += used;
  }

  const vectors = leafVectorsFor(task.id);

  if (task.id === "G4-B02") {
    const entryRange = project.file.ranges.find((r) => r.range_id === "entry");
    const splitRange = project.file.ranges.find((r) => r.range_id === "split_eq");
    if (entryRange === undefined || splitRange === undefined) {
      return {
        verified: false,
        passed: 0,
        failed: vectors.length,
        total: vectors.length,
        hostUnavailable: false,
        authoredBytes,
        catalogBytes,
        outsideSpanMutations: 0,
        detail: "missing entry or split_eq range",
      };
    }
    if (splitRange.catalog?.id !== "cli/opt_split_eq") {
      return {
        verified: false,
        passed: 0,
        failed: vectors.length,
        total: vectors.length,
        hostUnavailable: false,
        authoredBytes,
        catalogBytes,
        outsideSpanMutations: 0,
        detail: "missing placed catalog bundle cli/opt_split_eq in range split_eq",
      };
    }
    const startOff = Math.min(entryRange.file_offset, splitRange.file_offset);
    const endOff = Math.max(
      entryRange.file_offset + entryRange.capacity,
      splitRange.file_offset + splitRange.capacity,
    );
    const slice = appBytes.slice(startOff, endOff);
    // Verify call instruction executes through guest-exec over the combined image slice
    const entryCode = Uint8Array.from(slice);
    let passed = 0;
    let failed = 0;
    for (let i = 0; i < vectors.length; i++) {
      const v = vectors[i] as LeafVector;
      const reply = runGuest({
        code: entryCode,
        stdin: Buffer.from(v.stdinHex, "hex"),
        limits: DEFAULT_LIMITS,
        trace: false,
        maxSteps: 0,
        unverified: true,
        requireNamespaces: false,
        targetArch: task.target,
        profileId: task.profile,
      });
      if (reply.error !== "") {
        if (isHostUnavailableError(reply.error)) {
          return {
            verified: true,
            passed,
            failed,
            total: vectors.length,
            hostUnavailable: true,
            authoredBytes,
            catalogBytes,
            outsideSpanMutations: 0,
            detail: reply.error,
          };
        }
        failed += 1;
        continue;
      }
      if (reply.run.ok && reply.run.outcome === "returned") {
        const actual = toU64(BigInt(reply.run.resultDec));
        if (actual === v.expectedU64) passed += 1;
        else failed += 1;
      } else {
        failed += 1;
      }
    }
    return {
      verified: true,
      passed,
      failed,
      total: vectors.length,
      hostUnavailable: false,
      authoredBytes,
      catalogBytes,
      outsideSpanMutations: 0,
      detail: failed === 0 ? "ok" : `${String(failed)}/${String(vectors.length)} hidden vectors failed`,
    };
  }

  // elf64-pie project tasks: execute `leaf_main` bytes directly on hidden vectors
  const mainRange = project.file.ranges.find((r) => r.range_id === "leaf_main");
  if (mainRange === undefined) {
    return {
      verified: false,
      passed: 0,
      failed: vectors.length,
      total: vectors.length,
      hostUnavailable: false,
      authoredBytes,
      catalogBytes,
      outsideSpanMutations: 0,
      detail: "missing leaf_main range",
    };
  }
  const bytes = usedBytes(appBytes, mainRange);
  const res = runLeafVectors(task, bytes, vectors);
  return {
    verified: true,
    passed: res.passed,
    failed: res.failed,
    total: vectors.length,
    hostUnavailable: res.hostUnavailable,
    authoredBytes,
    catalogBytes,
    outsideSpanMutations: 0,
    detail: res.failed === 0 ? "ok" : `${String(res.failed)}/${String(vectors.length)} hidden vectors failed`,
  };
}

/** Evaluates a completed session workspace against the task's hidden oracle. */
export function evaluateTaskDeliverable(task: GateTask, workDir: string): OracleEvaluation {
  if (task.id === "G2-E02" || task.id === "G3-E01") {
    return evaluateStandaloneHexEdit(task, workDir);
  }
  if (task.id === "G2-E01" || task.id === "G3-E02" || task.id === "G4-B01" || task.id === "G4-B02") {
    return evaluateProjectTask(task, workDir);
  }

  // Gate 1 leaf authoring tasks
  const leafPath = join(workDir, task.deliverable);
  const vectors = leafVectorsFor(task.id);
  if (!existsSync(leafPath)) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: vectors.length,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `missing ${task.deliverable}`,
    };
  }
  const parsed = parseHexInput(readFileSync(leafPath, "utf8"));
  if (!parsed.ok || parsed.bytes.length === 0) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: vectors.length,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: "invalid leaf hex",
    };
  }

  const ver = runZeroInternal(
    ["verify-leaf", "--target", task.target, "--profile", task.profile, "--file", leafPath],
    workDir,
  );
  if (ver.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: 0,
      total: vectors.length,
      hostUnavailable: false,
      authoredBytes: parsed.bytes.length,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `verify-leaf refused: ${ver.stdout.slice(0, 240)}`,
    };
  }

  const res = runLeafVectors(task, parsed.bytes, vectors);
  return {
    verified: true,
    passed: res.passed,
    failed: res.failed,
    total: vectors.length,
    hostUnavailable: res.hostUnavailable,
    authoredBytes: parsed.bytes.length,
    catalogBytes: 0,
    outsideSpanMutations: 0,
    detail: res.failed === 0 ? "ok" : `${String(res.failed)}/${String(vectors.length)} hidden vectors failed`,
  };
}
