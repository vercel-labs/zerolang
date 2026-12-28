/**
 * Step 4 Replay Gate: surgically reverts historic verifier soundness fixes from
 * `#558`, `#595`, and `#646` one by one in an isolated temp copy of `src/` and runs ONLY
 * the generic whole-routine soundness fuzzer (`test/verifier-soundness-harness.ts`) —
 * never the historic regression tests — asserting that every reverted fix produces a
 * concrete soundness bypass caught by the fuzzer + concrete IR evaluator.
 *
 * Also verifies 0 bypasses against today's unmodified verifier.
 */
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export type HistoricFixPatch = {
  id: string;
  pr: "#558" | "#595" | "#646" | "simd";
  category:
    | "branch-refinement"
    | "widening-joins"
    | "loop-termination"
    | "span-bounds"
    | "call-clobbers"
    | "contract-entry-exit";
  description: string;
  file: string; // relative to repo root, under `src/`
  find: string;
  replace: string;
  extraEdits?: readonly { find: string; replace: string }[];
};

export type ReplayGateEntry = {
  id: string;
  pr: HistoricFixPatch["pr"];
  category: HistoricFixPatch["category"];
  caught: boolean;
  bypassCount: number;
  firstBypass: string | null;
  elapsedMs: number;
};

export type ReplayGateReport = {
  baselineBypasses: number;
  totalFixes: number;
  caughtFixes: number;
  missedIds: string[];
  entries: ReplayGateEntry[];
};

/**
 * Real surgical reverts of historic x86-64 verifier soundness fixes across all 6 hotspot
 * categories from `#558`, `#595`, and `#646`.
 */
export const HISTORIC_FIXES: readonly HistoricFixPatch[] = [
  // 1. Branch refinement
  {
    id: "558-subreg-sign-cmp-jns",
    pr: "#558",
    category: "branch-refinement",
    description: "8/16/32-bit `cmp reg, 0; jns` narrows wider register without checking operandBounds",
    file: "src/verify/transfer.ts",
    find: `      const bounds = operandBounds(next, result, flags.width);
      if (bounds !== null && normCc === "ns") {`,
    replace: `      if (normCc === "ns") {`,
  },
  {
    id: "595-nullable-ptr-32bit-test",
    pr: "#595",
    category: "branch-refinement",
    description: "32-bit `test edi, edi; jne` clears nullable on a 64-bit nullable pointer",
    file: "src/verify/transfer.ts",
    find: `    if (isPtr(held) && held.nullable) {
      if (flags.width !== 64) {
        return next;
      }`,
    replace: `    if (isPtr(held) && held.nullable) {`,
  },
  {
    id: "646-catalog-subreg-test-zero",
    pr: "#646",
    category: "branch-refinement",
    description: "8-bit `test sil, sil; je` narrows negative 64-bit int to 0 without checking width bounds",
    file: "src/catalog/verify.ts",
    find: `    if (held.tag === "int" && (flags.width === 64 || (held.lo >= 0 && held.hi <= widthMax(flags.width)))) {
      if (cc === "e") {`,
    replace: `    if (held.tag === "int") {
      if (cc === "e") {`,
  },

  // 2. Widening & pointer joins
  {
    id: "558-widen-drops-nullability",
    pr: "#558",
    category: "widening-joins",
    description: "widenState drops incoming back-edge pointer nullability",
    file: "src/verify/domain.ts",
    find: `        oldV.base,
        oldV.nullable || newV.nullable,
        oldV.bases,`,
    replace: `        oldV.base,
        oldV.nullable,
        oldV.bases,`,
  },
  {
    id: "646-catalog-and-negative-interval",
    pr: "#646",
    category: "span-bounds",
    description: "bitwise `and` on negative interval clamps to `0..dv.hi` instead of failing closed",
    file: "src/catalog/verify.ts",
    find: `    } else if (dv.tag === "int" && dv.lo >= 0) {
      let hi = dv.hi;`,
    replace: `    } else if (dv.tag === "int") {
      let hi = dv.hi;`,
  },

  // 3. Loop termination & counters
  {
    id: "558-oscillating-multi-backedge-loop",
    pr: "#558",
    category: "loop-termination",
    description: "multi-back-edge loop certifies opposing +1 and -1 counter updates without single-direction / single-write enforcement",
    file: "src/verify/loops.ts",
    find: `    if (commonSign === 0) {
      commonSign = sign;
    } else if (commonSign !== sign) {
      return refuse(insn, "the counter moves in opposite directions across loop paths, so it can oscillate");
    }`,
    replace: `    if (commonSign === 0) {
      commonSign = sign;
    }`,
    extraEdits: [
      {
        find: `        if (count !== 1) {
          fitsAll = false;
          break;
        }`,
        replace: `        if (count < 1) {
          fitsAll = false;
          break;
        }`,
      },
      {
        find: `        if (written === reg) {
          bodyWrites += 1;
          updateIndex = index;
        }`,
        replace: `        if (written === reg) {
          bodyWrites += 1;
          if (dominates(cfg, index, loop.back)) updateIndex = index;
        }`,
      },
      {
        find: `    if (bodyWrites !== 1 || updateIndex < 0) {`,
        replace: `    if (bodyWrites < 1 || updateIndex < 0) {`,
      },
    ],
  },
  {
    id: "646-event-counter-high8-inc-ch",
    pr: "#646",
    category: "loop-termination",
    description: "event-counter postpass counts `inc ch` (high8) as `rcx + 1`",
    file: "src/catalog/verify.ts",
    find: `        const fullOrLow32Cnt =
          insn.opWidth >= 32 &&
          (insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32");`,
    replace: `        const fullOrLow32Cnt = true;`,
  },

  // 4. Span bounds, RIP-relative rodata, pointer arithmetic, stack frames, negative math, spills
  {
    id: "558-nullable-ptr-arith-keeps-provenance",
    pr: "#558",
    category: "span-bounds",
    description: "pointer arithmetic on nullable pointer retains region provenance across subsequent null check",
    file: "src/verify/transfer.ts",
    find: `    case "ptr": {
      if (value.nullable && delta !== 0) {
        return topVal();
      }`,
    replace: `    case "ptr": {`,
  },
  {
    id: "558-pop-ignores-pushed-depth",
    pr: "#558",
    category: "span-bounds",
    description: "`pop` ignores `topPushed !== state.frame.rspOffset` and `add rsp` ignores `minDepth`",
    file: "src/verify/transfer.ts",
    find: `    if (reg === null || state.frame.pushes === 0 || state.frame.rspOffset < 8 || topPushed !== state.frame.rspOffset) {
      return "pop-without-push";
    }
    const depth = state.frame.rspOffset;
    const slot = state.frame.slots.get(depth);`,
    replace: `    if (reg === null || state.frame.pushes === 0 || state.frame.rspOffset < 8) {
      return "pop-without-push";
    }
    const depth = state.frame.rspOffset;
    const slot = state.frame.slots.get(topPushed > 0 ? topPushed : depth);`,
    extraEdits: [
      {
        find: `    if (nextOffset < state.frame.pushes * 8 || nextOffset < minDepth) {`,
        replace: `    if (nextOffset < state.frame.pushes * 8) {`,
      },
    ],
  },
  {
    id: "595-rip-relative-rodata-base-check",
    pr: "#595",
    category: "span-bounds",
    description: "RIP-relative load checks raw `access.disp >= 0` instead of `target >= rodata.base`",
    file: "src/verify/bounds.ts",
    find: `if (target < rodata.base) {`,
    replace: `if (access.disp < 0) {`,
  },
  {
    id: "595-shared-region-label-span-transfer",
    pr: "#595",
    category: "span-bounds",
    description: "shared region label merges two pointer params into one RegionState so one driver's guard proves the other's access",
    file: "src/verify/contract-check.ts",
    find: `    if (used) {
      regionId = binding.region + "#" + binding.reg;
    }`,
    replace: `    if (false && used) {
      regionId = binding.region + "#" + binding.reg;
    }`,
  },
  {
    id: "646-catalog-shr-negative-interval",
    pr: "#646",
    category: "span-bounds",
    description: "logical `shr` on negative interval clamps `lo` to 0 instead of failing closed",
    file: "src/catalog/verify.ts",
    find: `  if (op === "shr" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int" && dv.lo >= 0) {
      if (insn.immediate !== null && insn.immediate > 0 && insn.immediate < insn.opWidth) {
        const f = Math.pow(2, insn.immediate);
        const lo = Math.floor(dv.lo / f);`,
    replace: `  if (op === "shr" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int") {
      if (insn.immediate !== null && insn.immediate > 0 && insn.immediate < insn.opWidth) {
        const f = Math.pow(2, insn.immediate);
        const lo = dv.lo >= 0 ? Math.floor(dv.lo / f) : 0;`,
  },
  {
    id: "646-catalog-pushed-ptr-stale-walks",
    pr: "#646",
    category: "span-bounds",
    description: "pushed/spilled pointer retains stale `walks` after its walking counter changes",
    file: "src/catalog/verify.ts",
    find: `function dropNonRegPtrWalks(state: CatState, writtenRegs: readonly string[]): void {
  if (writtenRegs.length === 0) return;`,
    replace: `function dropNonRegPtrWalks(_state: CatState, _writtenRegs: readonly string[]): void {
  return;`,
  },

  // 5. Call clobbers
  {
    id: "558-call-clobbers-ignored",
    pr: "#558",
    category: "call-clobbers",
    description: "checkContractRegisters omits resolved callee clobbers (`callTargets` not passed)",
    file: "src/verify/bounds.ts",
    find: `    const discipline = checkContractRegisters(contract, insns, profile, callTargets);`,
    replace: `    const discipline = checkContractRegisters(contract, insns, profile, null);`,
  },

  // 6. Contract entry/exit & postconditions
  {
    id: "595-contract-entry-64bit-int-clamped-32bit",
    pr: "#595",
    category: "contract-entry-exit",
    description: "contract entry clamps full-width 64-bit integer param to 32-bit tracked range instead of `top`",
    file: "src/verify/contract-check.ts",
    find: `  for (const reg of wideIntRegs) {
    const index = archGprIndex(arch, reg);
    if (index < 0) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter registers",
          \`parameter register "\${reg}" is not a general-purpose register\`,
        ),
      };
    }
    regs[index] = topVal();
  }`,
    replace: `  for (const reg of wideIntRegs) {
    const index = archGprIndex(arch, reg);
    if (index >= 0) regs[index] = intVal(0, profile.maxTracked, null, null);
  }`,
  },
  {
    id: "595-top-return-passes-bounded-int",
    pr: "#595",
    category: "contract-entry-exit",
    description: "unknown (`top`) 64-bit return value passes bounded integer return contract",
    file: "src/verify/contract-check.ts",
    find: `    if (
      ret.kind === "int" &&
      ret.width === 64 &&
      !ret.signed &&
      ret.min === 0 &&
      ret.max === "profile.max_u64" &&
      ret.max_param === undefined
    ) {
      return null;
    }`,
    replace: `    if (ret.kind === "int") {
      return null;
    }`,
  },
  {
    id: "595-max-param-return-unchecked",
    pr: "#595",
    category: "contract-entry-exit",
    description: "integer return check skips `max_param` postcondition",
    file: "src/verify/contract-check.ts",
    find: `    if (ret.max_param !== undefined) {
      const paramReg = resolveParamReg(contract, ret.max_param, "int");`,
    replace: `    if (false && ret.max_param !== undefined) {
      const paramReg = resolveParamReg(contract, ret.max_param, "int");`,
  },
  {
    id: "595-ptr-alias-ambiguous-multibase",
    pr: "#595",
    category: "contract-entry-exit",
    description: "`ptr_alias` return check accepts an ambiguous multi-base pointer",
    file: "src/verify/contract-check.ts",
    find: `      !isPtr(aliased) ||
      ptrIsAmbiguous(value) ||
      ptrIsAmbiguous(aliased) ||`,
    replace: `      !isPtr(aliased) ||
      ptrIsAmbiguous(aliased) ||`,
  },
  {
    id: "595-ptr-alias-mutated-exit-reg",
    pr: "#595",
    category: "contract-entry-exit",
    description: "`ptr_alias` compares against mutated exit register instead of entry value of `same_as_param`",
    file: "src/verify/contract-check.ts",
    find: `    const entry = contractEntryState(contract, profile);
    const aliased = entry.ok ? returnValue(entry.state, paramReg, arch) : topVal();
    if (
      !isPtr(aliased) ||
      ptrIsAmbiguous(value) ||
      ptrIsAmbiguous(aliased) ||
      aliased.base !== value.base ||
      (value.nullable && !aliased.nullable)
    ) {
      return refuse(
        "return-value",
        insn,
        "return value",
        \`return \${ret.name} (\${ret.reg}) must alias entry parameter \${ret.same_as_param}, which holds a different region, multiple candidate regions, or no region at all\`,
      );
    }
    if (value.offLo !== 0 || value.offHi !== 0) {`,
    replace: `    const aliased = returnValue(state, paramReg, arch);
    if (
      !isPtr(aliased) ||
      ptrIsAmbiguous(value) ||
      ptrIsAmbiguous(aliased) ||
      aliased.base !== value.base ||
      (value.nullable && !aliased.nullable)
    ) {
      return refuse(
        "return-value",
        insn,
        "return value",
        \`return \${ret.name} (\${ret.reg}) must alias entry parameter \${ret.same_as_param}, which holds a different region, multiple candidate regions, or no region at all\`,
      );
    }
    if (value.offLo !== aliased.offLo || value.offHi !== aliased.offHi) {`,
  },

  // 7. Vector alignment, SysV stack residue, and width-scoped bitscan bounds
  {
    id: "simd-bounds-drop-required-align",
    pr: "simd",
    category: "span-bounds",
    description: "skipping requiredAlign enforcement admits misaligned 16B movdqa and 64B vmovdqa64 loads",
    file: "src/verify/bounds.ts",
    find: `  for (const access of insn.memAccess) {
    // Atomic memory operations (AArch64 \`opClass === "atomic"\` / x86-64 \`lockPrefix\`) require
    // natural operand-width alignment (2/4/8 B) to prevent architectural alignment faults and
    // cross-cacheline atomic tearing.
    const baseReq = access.requiredAlign ?? 1;
    const needsNaturalAlign = insn.lockPrefix === true || insn.opClass === "atomic";
    const req = needsNaturalAlign && access.width > baseReq ? access.width : baseReq;
    if (req <= 1) {
      continue;
    }`,
    replace: `  for (const access of insn.memAccess) {
    // Atomic memory operations (AArch64 \`opClass === "atomic"\` / x86-64 \`lockPrefix\`) require
    // natural operand-width alignment (2/4/8 B) to prevent architectural alignment faults and
    // cross-cacheline atomic tearing.
    const baseReq = access.requiredAlign ?? 1;
    const req = 1;
    if (req <= 1) {
      continue;
    }`,
  },
  {
    id: "simd-stack-align-drop-residue",
    pr: "simd",
    category: "span-bounds",
    description: "assuming 16-byte entry rsp alignment instead of SysV mod16_8 admits misaligned movdqa [rsp] spills",
    file: "src/verify/align.ts",
    find: `  if (entryResidue === "mod16_8") {
    const mod16 = ((8 + rel) % 16 + 16) % 16;`,
    replace: `  if (entryResidue === "mod16_8") {
    const mod16 = ((rel % 16) + 16) % 16;`,
  },
  {
    id: "simd-nonzero-width-ignore-slice",
    pr: "simd",
    category: "branch-refinement",
    description: "ignoring nonZeroWidth <= opWidth lets 64-bit test rsi, rsi tighten 32-bit tzcnt eax, esi to [0, 31]",
    file: "src/verify/transfer.ts",
    find: `  if ((op === "tzcnt" || op === "lzcnt") && insn.dstReg !== null) {
    const w: NonZeroWidth = insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64;
    let provenNonZero = false;
    if (insn.memAccess.length === 0 && insn.srcReg !== null) {
      const srcNz = effectiveNonZeroWidth(getReg(state, insn.srcReg));
      provenNonZero = srcNz !== undefined && srcNz <= w;`,
    replace: `  if ((op === "tzcnt" || op === "lzcnt") && insn.dstReg !== null) {
    const w: NonZeroWidth = insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64;
    let provenNonZero = false;
    if (insn.memAccess.length === 0 && insn.srcReg !== null) {
      const srcNz = effectiveNonZeroWidth(getReg(state, insn.srcReg));
      provenNonZero = srcNz !== undefined;`,
  },
];

function runSingleRevertInDir(dir: string, patch: HistoricFixPatch, seed: number): ReplayGateEntry {
  const t0 = Date.now();
  const targetPath = join(dir, patch.file);
  const original = readFileSync(targetPath, "utf8");
  try {
    let text = original;
    const edits = [{ find: patch.find, replace: patch.replace }, ...(patch.extraEdits ?? [])];
    for (const ed of edits) {
      const firstIdx = text.indexOf(ed.find);
      if (firstIdx < 0) {
        throw new Error(`replay-gate patch '${patch.id}' did not match ${patch.file}`);
      }
      if (text.indexOf(ed.find, firstIdx + 1) >= 0) {
        throw new Error(`replay-gate patch '${patch.id}' matched multiple times in ${patch.file}`);
      }
      text = text.slice(0, firstIdx) + ed.replace + text.slice(firstIdx + ed.find.length);
    }
    writeFileSync(targetPath, text, "utf8");

    const harnessUrl = pathToFileURL(join(dir, "test", "verifier-soundness-harness.ts")).href;
    const evalScript = `
      import { runFuzzCampaign, DEFAULT_VERIFIERS } from ${JSON.stringify(harnessUrl)};
      const rep = runFuzzCampaign(DEFAULT_VERIFIERS, ${String(seed)}, false);
      process.stdout.write(JSON.stringify({
        bypassCount: rep.bypasses.length,
        firstBypass: rep.bypasses.length > 0 ? rep.bypasses[0].violationKind + ": " + rep.bypasses[0].detail : null
      }));
    `;
    const raw = execFileSync(process.execPath, ["--input-type=module", "-e", evalScript], {
      cwd: dir,
      encoding: "utf8",
      timeout: 30000,
    });
    const parsed = JSON.parse(raw) as { bypassCount: number; firstBypass: string | null };
    return {
      id: patch.id,
      pr: patch.pr,
      category: patch.category,
      caught: parsed.bypassCount > 0,
      bypassCount: parsed.bypassCount,
      firstBypass: parsed.firstBypass,
      elapsedMs: Date.now() - t0,
    };
  } finally {
    writeFileSync(targetPath, original, "utf8");
  }
}

export function runReplayGate(
  repoRoot: string = resolve("."),
  seed: number = 0x5eed1234,
): ReplayGateReport {
  const dir = mkdtempSync(join(tmpdir(), "zl-replay-gate-"));
  try {
    cpSync(join(repoRoot, "src"), join(dir, "src"), { recursive: true });
    cpSync(join(repoRoot, "test", "verifier-soundness-harness.ts"), join(dir, "test", "verifier-soundness-harness.ts"));
    cpSync(join(repoRoot, "test", "elf-fixture.ts"), join(dir, "test", "elf-fixture.ts"));

    const harnessUrl = pathToFileURL(join(dir, "test", "verifier-soundness-harness.ts")).href;
    const baseScript = `
      import { runFuzzCampaign, DEFAULT_VERIFIERS } from ${JSON.stringify(harnessUrl)};
      const rep = runFuzzCampaign(DEFAULT_VERIFIERS, ${String(seed)}, false);
      process.stdout.write(JSON.stringify({ bypassCount: rep.bypasses.length }));
    `;
    const baseOut = execFileSync(process.execPath, ["--input-type=module", "-e", baseScript], {
      cwd: dir,
      encoding: "utf8",
      timeout: 30000,
    });
    const baselineBypasses = (JSON.parse(baseOut) as { bypassCount: number }).bypassCount;

    const entries: ReplayGateEntry[] = [];
    const missedIds: string[] = [];
    for (const patch of HISTORIC_FIXES) {
      const entry = runSingleRevertInDir(dir, patch, seed);
      entries.push(entry);
      if (!entry.caught) missedIds.push(patch.id);
    }

    return {
      baselineBypasses,
      totalFixes: HISTORIC_FIXES.length,
      caughtFixes: entries.filter((e) => e.caught).length,
      missedIds,
      entries,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// CLI entry when executed directly via `node scripts/replay-gate.ts`
const isMain = process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const report = runReplayGate(resolve("."));
  console.log(JSON.stringify(report, null, 2));
  if (report.baselineBypasses !== 0 || report.missedIds.length !== 0) {
    process.exit(1);
  }
}
