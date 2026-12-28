/**
 * Soundness mutation harness with kill-rate ratchet.
 *
 * Discovers fail-closed refusal sites (`return { ok: false, code: "..." ... };`)
 * in a target verifier module, suppresses each site one at a time in an isolated
 * temporary mirror (never modifying the repository tree), and runs the specified
 * test suite to verify the oracle kills each soundness-bypass mutant.
 *
 * Exits 0 when `killRate >= minKillRate` and baseline passes; exits 1 otherwise.
 */
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  lstatSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT: string = fileURLToPath(new URL("..", import.meta.url));

export type RefusalMutantSite = {
  readonly id: string;
  readonly line: number;
  readonly code: string;
  readonly startOffset: number;
  readonly endOffset: number;
};

export type MutantOutcome = {
  readonly id: string;
  readonly line: number;
  readonly code: string;
  readonly killed: boolean;
  readonly exitStatus: number | null;
};

export type SoundnessMutationReport = {
  readonly ok: boolean;
  readonly baselineOk: boolean;
  readonly target: string;
  readonly testPath: string;
  readonly totalMutants: number;
  readonly killed: number;
  readonly survived: number;
  readonly killRate: number;
  readonly minKillRate: number;
  readonly outcomes: readonly MutantOutcome[];
};

const REFUSAL_RETURN_RE = /return\s*\{\s*ok:\s*false\s*,/g;
const CODE_LITERAL_RE = /\bcode:\s*["']([^"']+)["']/;

/**
 * Finds standalone `return { ok: false, ... };` refusal blocks in `source`.
 */
export function discoverRefusalMutants(
  source: string,
  filterCodes?: readonly string[],
): RefusalMutantSite[] {
  const sites: RefusalMutantSite[] = [];
  const allowCodes = filterCodes !== undefined && filterCodes.length > 0 ? new Set(filterCodes) : null;

  REFUSAL_RETURN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = REFUSAL_RETURN_RE.exec(source)) !== null) {
    const startOffset = match.index;
    const openBrace = source.indexOf("{", startOffset);
    if (openBrace < 0) continue;

    // Walk balanced braces, skipping string literals.
    let depth = 0;
    let i = openBrace;
    let quote = 0;
    let closeBrace = -1;
    while (i < source.length) {
      const ch = source.charCodeAt(i);
      if (quote !== 0) {
        if (ch === 92 && i + 1 < source.length) {
          i += 2;
          continue;
        }
        if (ch === quote) quote = 0;
        i += 1;
        continue;
      }
      if (ch === 34 || ch === 39 || ch === 96) {
        quote = ch;
        i += 1;
        continue;
      }
      if (ch === 123) depth += 1;
      else if (ch === 125) {
        depth -= 1;
        if (depth === 0) {
          closeBrace = i;
          break;
        }
      }
      i += 1;
    }
    if (closeBrace < 0) continue;

    let endOffset = closeBrace + 1;
    while (endOffset < source.length && (source[endOffset] === " " || source[endOffset] === "\t")) {
      endOffset += 1;
    }
    if (source[endOffset] === ";") endOffset += 1;

    const snippet = source.slice(startOffset, endOffset);
    const codeMatch = CODE_LITERAL_RE.exec(snippet);
    const code = codeMatch !== null ? (codeMatch[1] as string) : "unknown";
    if (allowCodes !== null && !allowCodes.has(code)) continue;

    // Compute 1-based line number.
    let line = 1;
    for (let k = 0; k < startOffset; k++) {
      if (source.charCodeAt(k) === 10) line += 1;
    }

    sites.push({
      id: `${code}@L${String(line)}`,
      line,
      code,
      startOffset,
      endOffset,
    });
  }

  return sites;
}

export function applyRefusalBypassMutant(source: string, site: RefusalMutantSite): string {
  return source.slice(0, site.startOffset) + `void 0; /* soundness-mutant:${site.id} */` + source.slice(site.endOffset);
}

/**
 * Mirrors `root` into `mirrorDir` using symlinks for unrelated top-level entries,
 * creating real directories and real file copies for `targetRel`'s parent directory
 * and `testRel` so Node ESM resolves both direct and sibling imports to the
 * mutated copy while leaving the real repository completely untouched.
 */
function buildIsolatedMirror(
  root: string,
  mirrorDir: string,
  targetRel: string,
  testRel: string | null,
): string {
  const ensureRealPath = (relPath: string, copyParentFiles: boolean): void => {
    const parts = relPath.split("/").filter((p) => p.length > 0);
    let curSrc = root;
    let curDst = mirrorDir;
    for (let depth = 0; depth < parts.length; depth++) {
      const seg = parts[depth]!;
      if (existsSync(curDst) && lstatSync(curDst).isSymbolicLink()) {
        rmSync(curDst, { force: true });
      }
      mkdirSync(curDst, { recursive: true });
      const isLast = depth === parts.length - 1;
      for (const entry of readdirSync(curSrc)) {
        if (entry === ".git" || entry === "dist") continue;
        const srcPath = join(curSrc, entry);
        const dstPath = join(curDst, entry);
        if (entry === seg) {
          if (isLast) {
            if (existsSync(dstPath)) {
              rmSync(dstPath, { recursive: true, force: true });
            }
            writeFileSync(dstPath, readFileSync(srcPath, "utf8"), "utf8");
          } else if (existsSync(dstPath) && lstatSync(dstPath).isSymbolicLink()) {
            rmSync(dstPath, { force: true });
          }
          continue;
        }
        if (isLast && copyParentFiles && entry.endsWith(".ts")) {
          if (existsSync(dstPath) && lstatSync(dstPath).isSymbolicLink()) {
            rmSync(dstPath, { force: true });
          }
          if (!existsSync(dstPath)) {
            writeFileSync(dstPath, readFileSync(srcPath, "utf8"), "utf8");
          }
          continue;
        }
        if (!existsSync(dstPath)) {
          symlinkSync(srcPath, dstPath);
        }
      }
      curSrc = join(curSrc, seg);
      curDst = join(curDst, seg);
    }
  };

  if (testRel !== null) {
    ensureRealPath(testRel, false);
  }
  ensureRealPath(targetRel, true);
  const mirrorTarget = join(mirrorDir, targetRel);
  if (lstatSync(mirrorTarget).isSymbolicLink()) {
    throw new Error(`soundness-mutate: mirror target '${mirrorTarget}' must not be a symlink`);
  }
  return mirrorTarget;
}

export type RunSoundnessMutationOptions = {
  readonly root?: string;
  readonly targetRel: string;
  readonly testPath: string;
  readonly filterCodes?: readonly string[];
  readonly maxMutants?: number;
  readonly minKillRate?: number;
  readonly timeoutMs?: number;
};

export function runSoundnessMutation(opts: RunSoundnessMutationOptions): SoundnessMutationReport {
  const root = resolve(opts.root ?? DEFAULT_ROOT);
  const targetRel = opts.targetRel.replace(/\\/g, "/");
  const targetAbs = resolve(root, targetRel);
  const minKillRate = opts.minKillRate ?? 1.0;
  const timeoutMs = opts.timeoutMs ?? 30_000;

  const original = readFileSync(targetAbs, "utf8");
  const allSites = discoverRefusalMutants(original, opts.filterCodes);
  const sites = opts.maxMutants !== undefined ? allSites.slice(0, opts.maxMutants) : allSites;

  const work = mkdtempSync(join(tmpdir(), "zerolang-soundness-mutate-"));
  try {
    const resolvedTest = resolve(root, opts.testPath);
    const testRelRaw = relative(root, resolvedTest).replace(/\\/g, "/");
    const testInsideRoot = !testRelRaw.startsWith("..");
    const mirrorTarget = buildIsolatedMirror(root, work, targetRel, testInsideRoot ? testRelRaw : null);
    const testInMirror = testInsideRoot ? join(work, testRelRaw) : resolvedTest;

    const childEnv: NodeJS.ProcessEnv = { ...process.env };
    delete childEnv["NODE_TEST_CONTEXT"];

    const runOracle = (): number | null => {
      const r = spawnSync(process.execPath, ["--test", testInMirror], {
        cwd: work,
        env: childEnv,
        encoding: "utf8",
        timeout: timeoutMs,
      });
      return r.status;
    };

    const baselineStatus = runOracle();
    const baselineOk = baselineStatus === 0;
    if (!baselineOk) {
      return {
        ok: false,
        baselineOk: false,
        target: targetRel,
        testPath: opts.testPath,
        totalMutants: sites.length,
        killed: 0,
        survived: sites.length,
        killRate: 0,
        minKillRate,
        outcomes: [],
      };
    }

    const outcomes: MutantOutcome[] = [];
    let killed = 0;

    for (let i = 0; i < sites.length; i++) {
      const site = sites[i]!;
      const mutated = applyRefusalBypassMutant(original, site);
      writeFileSync(mirrorTarget, mutated, "utf8");
      const status = runOracle();
      const isKilled = status !== 0;
      if (isKilled) killed += 1;
      outcomes.push({
        id: site.id,
        line: site.line,
        code: site.code,
        killed: isKilled,
        exitStatus: status,
      });
    }

    const total = sites.length;
    const survived = total - killed;
    const killRate = total === 0 ? 0 : killed / total;
    const ok = total > 0 && killRate >= minKillRate;

    return {
      ok,
      baselineOk: true,
      target: targetRel,
      testPath: opts.testPath,
      totalMutants: total,
      killed,
      survived,
      killRate,
      minKillRate,
      outcomes,
    };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function main(): number {
  const argv = process.argv.slice(2);
  let targetRel = "src/verify/alloc-liveness.ts";
  let testPath = "test/alloc-liveness.test.ts";
  let minKillRate = 1.0;
  let maxMutants: number | undefined;
  let filterCodes: string[] | undefined;
  let asJson = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--target" && i + 1 < argv.length) {
      targetRel = argv[++i]!;
    } else if (a === "--test" && i + 1 < argv.length) {
      testPath = argv[++i]!;
    } else if (a === "--min-kill-rate" && i + 1 < argv.length) {
      minKillRate = Number(argv[++i]!);
    } else if (a === "--max-mutants" && i + 1 < argv.length) {
      maxMutants = Number(argv[++i]!);
    } else if (a === "--codes" && i + 1 < argv.length) {
      filterCodes = argv[++i]!.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
    } else if (a === "--json") {
      asJson = true;
    } else {
      console.error("usage: node scripts/soundness-mutate.ts [--target <src>] [--test <test>] [--codes <c1,c2>] [--max-mutants <N>] [--min-kill-rate <0..1>] [--json]");
      return 2;
    }
  }

  const report = runSoundnessMutation({
    targetRel,
    testPath,
    filterCodes,
    maxMutants,
    minKillRate,
  });

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `soundness-mutate: ${report.target} — ${String(report.killed)}/${String(report.totalMutants)} killed ` +
        `(${(report.killRate * 100).toFixed(1)}%, min ${(report.minKillRate * 100).toFixed(1)}%)`,
    );
    for (const o of report.outcomes) {
      if (!o.killed) {
        console.error(`  SURVIVED: ${o.id} (exit ${String(o.exitStatus)})`);
      }
    }
  }
  return report.ok ? 0 : 1;
}

const isEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntry) {
  process.exitCode = main();
}
