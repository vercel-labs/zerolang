/**
 * Read-only proof-hint scaffolder (`zero --experimental=prove scaffold`).
 *
 * Inspects a machine-code routine (`linux-x86_64` or `linux-aarch64`) using the existing
 * decoders (`decodeLeaf`, `decodeArm64Leaf`), CFG builder (`buildCfg`), and leaf verifier
 * (`verifyLeafWithStates`) to emit a valid, deterministic `zerolang-proof-hints-v1` template
 * pre-populated with:
 *  - ABI / contract `reg_bindings` and `ret_bindings`
 *  - Exact natural loop header `cutpoints` (byte offsets in `0x...` hex)
 *  - Preserved parameter-register equality seeds (for registers never written in the loop or prologue)
 *  - Inferred single-write monotone loop counter registers and termination `ranking` measures
 *  - `auto_frame: true` when loops exist and no memory stores occur
 *
 * Writes zero files to disk and generates zero machine-code bytes.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../../arch/insn.ts";
import type { RoutineContract } from "../../catalog/schema.ts";
import { buildCfg, dominates, type Cfg, type NaturalLoop } from "../../verify/cfg.ts";
import { decodeArm64Leaf } from "../../verify/decode-arm64.ts";
import { decodeLeaf } from "../../verify/decode-x64.ts";
import { inferContract } from "../../verify/infer-contract.ts";
import { FUNC_V2_PROFILE, verifyLeafWithStates, type LeafProfile } from "../../verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../../verify/isa-arm64.ts";
import {
  arm64SubRegForSort,
  canonicalArm64RegBase,
  canonicalX64RegBase,
  HINTS_SCHEMA,
  subRegForSort,
} from "./hints.ts";
import type { RoutineSpec, SpecSort } from "./types.ts";

export const PROVE_SCAFFOLD_SCHEMA = "zerolang-prove-scaffold-v1";

const SYSV_X64_PARAM_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const AAPCS64_PARAM_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];

export type ScaffoldExprJson =
  | { op: "lit"; sort: "bool"; v: boolean }
  | { op: "param"; name: string }
  | { op: "reg"; name: string; sort: "u8" | "u32" | "u64" }
  | { op: "eq" | "ule"; a: ScaffoldExprJson; b: ScaffoldExprJson }
  | { op: "sub"; a: ScaffoldExprJson; b: ScaffoldExprJson }
  | { op: "and"; args: ScaffoldExprJson[] };

export type ScaffoldInvariantJson = {
  label: string;
  offset: string;
  expr: ScaffoldExprJson;
  ranking: ScaffoldExprJson | null;
};

export type ScaffoldHintsJson = {
  schema: "zerolang-proof-hints-v1";
  target: "linux-x86_64" | "linux-aarch64";
  reg_bindings: Record<string, string>;
  ret_bindings: Record<string, string>;
  invariants: ScaffoldInvariantJson[];
  auto_frame?: boolean;
};

export type ScaffoldLoopSummary = {
  header_offset: number;
  header_hex: string;
  body_insn_count: number;
  back_edges: string[];
  written_regs: string[];
  preserved_param_regs: string[];
  inferred_counter_reg: string | null;
  inferred_direction: "down" | "up" | null;
};

export type ScaffoldAnalysis = {
  target: "linux-x86_64" | "linux-aarch64";
  profile: string;
  code_bytes: number;
  insn_count: number;
  code_sha256: string;
  verified_leaf: boolean;
  verify_code: string;
  stack_bytes: number;
  has_mem_store: boolean;
  loops: ScaffoldLoopSummary[];
};

export type ProofScaffoldReport = {
  schema: "zerolang-prove-scaffold-v1";
  ok: true;
  hints: ScaffoldHintsJson;
  analysis: ScaffoldAnalysis;
};

export type BuildScaffoldOptions = {
  target: "linux-x86_64" | "linux-aarch64";
  bytes: readonly number[];
  spec: RoutineSpec | null;
  contract: RoutineContract | null;
  profile?: LeafProfile | null;
};

export type BuildScaffoldResult =
  | { ok: true; report: ProofScaffoldReport }
  | { ok: false; code: string; message: string };

function sha256Bytes(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) buf[i] = bytes[i] as number;
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function canonicalBase(target: "linux-x86_64" | "linux-aarch64", reg: string): string | null {
  return target === "linux-aarch64" ? canonicalArm64RegBase(reg) : canonicalX64RegBase(reg);
}

function subRegForTarget(target: "linux-x86_64" | "linux-aarch64", base: string, sort: SpecSort): string {
  if (target === "linux-aarch64") {
    return arm64SubRegForSort(base, sort) ?? base;
  }
  return subRegForSort(base, sort) ?? base;
}

function hintSortForParam(sort: SpecSort): "u8" | "u32" | "u64" {
  if (sort === "u8") return "u8";
  if (sort === "u32") return "u32";
  return "u64";
}

function collectWrittenBases(
  target: "linux-x86_64" | "linux-aarch64",
  insns: readonly DecodedInsn[],
  indices: readonly number[],
): Set<string> {
  const written = new Set<string>();
  for (let i = 0; i < indices.length; i++) {
    const insn = insns[indices[i] as number] as DecodedInsn;
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const b = canonicalBase(target, insn.writesRegs[w] as string);
      if (b !== null) written.add(b);
    }
  }
  return written;
}

type CounterCandidate = {
  reg64: string;
  direction: "down" | "up";
};

function inferLoopCounter(
  target: "linux-x86_64" | "linux-aarch64",
  insns: readonly DecodedInsn[],
  cfg: Cfg | null,
  bodyIndices: readonly number[],
  backIndices: readonly number[],
): CounterCandidate | null {
  const writeCounts = new Map<string, number>();
  const writeIdxByReg = new Map<string, number>();

  for (let i = 0; i < bodyIndices.length; i++) {
    const insnIdx = bodyIndices[i] as number;
    const insn = insns[insnIdx] as DecodedInsn;
    const seenThisInsn = new Set<string>();
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const b = canonicalBase(target, insn.writesRegs[w] as string);
      if (b !== null && b !== "rsp" && b !== "sp") seenThisInsn.add(b);
    }
    for (const b of seenThisInsn) {
      writeCounts.set(b, (writeCounts.get(b) ?? 0) + 1);
      writeIdxByReg.set(b, insnIdx);
    }
  }

  // Deterministic order: prefer countdown first, then countup, sorted by register name.
  // Require the counter update to dominate every back edge so conditional accumulators are ignored.
  const downCands: string[] = [];
  const upCands: string[] = [];
  for (const [reg, count] of writeCounts) {
    if (count !== 1) continue;
    const updateIdx = writeIdxByReg.get(reg) as number;
    if (cfg !== null) {
      let domAll = true;
      for (let b = 0; b < backIndices.length; b++) {
        if (!dominates(cfg, updateIdx, backIndices[b] as number)) {
          domAll = false;
          break;
        }
      }
      if (!domAll) continue;
    }
    const insn = insns[updateIdx] as DecodedInsn;
    if (insn.memAccess.length > 0) continue;
    const op = insn.opName.toLowerCase();
    const dstBase = insn.dstReg !== null ? canonicalBase(target, insn.dstReg) : null;
    if (dstBase !== reg) continue;

    if (op === "dec") {
      downCands.push(reg);
      continue;
    }
    if (op === "inc") {
      upCands.push(reg);
      continue;
    }
    if ((op === "sub" || op === "subs") && insn.immediate !== null && insn.immediate > 0) {
      const srcBase = insn.srcReg !== null ? canonicalBase(target, insn.srcReg) : reg;
      if (srcBase === reg && insn.srcReg2 === null) downCands.push(reg);
      continue;
    }
    if ((op === "add" || op === "adds") && insn.immediate !== null && insn.immediate !== 0) {
      const srcBase = insn.srcReg !== null ? canonicalBase(target, insn.srcReg) : reg;
      if (srcBase === reg && insn.srcReg2 === null) {
        if (insn.immediate < 0) downCands.push(reg);
        else upCands.push(reg);
      }
      continue;
    }
    if ((op === "shr" || op === "lsr") && insn.immediate !== null && insn.immediate > 0) {
      const srcBase = insn.srcReg !== null ? canonicalBase(target, insn.srcReg) : reg;
      if (srcBase === reg) downCands.push(reg);
      continue;
    }
  }

  downCands.sort();
  upCands.sort();
  if (downCands.length > 0) return { reg64: downCands[0] as string, direction: "down" };
  if (upCands.length > 0) return { reg64: upCands[0] as string, direction: "up" };
  return null;
}

function findBoundParamForCountup(
  spec: RoutineSpec | null,
  boundRegsByParam: Map<string, { reg: string; base: string; sort: SpecSort }>,
  counterReg64: string,
): string | null {
  if (spec === null) return null;
  // Prefer a pointer's span parameter (e.g. `len` / `n`), then any u64 integer parameter not bound to counterReg64.
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as RoutineSpec["params"][number];
    if (p.kind === "ptr" && p.spanParam !== null) {
      const spInfo = boundRegsByParam.get(p.spanParam);
      if (spInfo === undefined || spInfo.base !== counterReg64) {
        return p.spanParam;
      }
    }
  }
  const u64Params: string[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as RoutineSpec["params"][number];
    if (p.kind === "int" && p.sort === "u64") {
      const info = boundRegsByParam.get(p.name);
      if (info === undefined || info.base !== counterReg64) {
        u64Params.push(p.name);
      }
    }
  }
  return u64Params.length === 1 ? (u64Params[0] as string) : null;
}

/**
 * Generates a read-only `zerolang-proof-hints-v1` scaffold plus structured CFG/loop analysis
 * for an `x86-64` or `aarch64` routine.
 */
export function buildProofScaffold(opts: BuildScaffoldOptions): BuildScaffoldResult {
  if (opts.bytes.length === 0) {
    return { ok: false, code: "scaffold-empty-bytes", message: "routine bytes must not be empty" };
  }
  const profile: LeafProfile =
    opts.profile ?? (opts.target === "linux-aarch64" ? LEAF_ARM64_PROFILE : FUNC_V2_PROFILE);
  const maxInsns = opts.target === "linux-aarch64" ? Math.floor(profile.maxLeafBytes / 4) : profile.maxLeafBytes;
  if (opts.bytes.length > profile.maxLeafBytes) {
    return {
      ok: false,
      code: "capacity-overflow",
      message: `routine is ${String(opts.bytes.length)} bytes; profile ${profile.id} maximum is ${String(profile.maxLeafBytes)}`,
    };
  }

  const ver = verifyLeafWithStates(opts.bytes, profile, null, opts.contract);
  let insns: DecodedInsn[];
  const verifiedLeaf = ver.ok;
  const verifyCode = ver.result.code;
  const stackBytes = ver.ok && ver.result.facts !== null ? ver.result.facts.stackBytes : 0;

  if (ver.ok) {
    insns = ver.insns;
  } else {
    if (ver.result.code === "capacity-overflow") {
      return { ok: false, code: ver.result.code, message: ver.result.message };
    }
    const dec = opts.target === "linux-aarch64" ? decodeArm64Leaf(opts.bytes) : decodeLeaf(opts.bytes);
    if (!dec.ok) {
      return {
        ok: false,
        code: "scaffold-decode-failed",
        message: `unable to decode ${opts.target} routine at offset 0x${dec.offset.toString(16)}: ${dec.message}`,
      };
    }
    if (dec.insns.length > maxInsns) {
      return {
        ok: false,
        code: "capacity-overflow",
        message: `decoded ${String(dec.insns.length)} instructions; profile ${profile.id} maximum is ${String(maxInsns)}`,
      };
    }
    insns = dec.insns;
  }

  let hasMemStore = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    for (let m = 0; m < insn.memAccess.length; m++) {
      const mk = (insn.memAccess[m] as DecodedInsn["memAccess"][number]).kind;
      if (mk === "write" || mk === "readwrite") {
        hasMemStore = true;
        break;
      }
    }
    if (hasMemStore) break;
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  const cfgRes = buildCfg(insns, indexOf, opts.bytes.length);
  const rawLoops: NaturalLoop[] = cfgRes.ok ? cfgRes.cfg.loops : [];

  // Deduplicate loops by header index (merging bodies and back edges if a header has multiple back edges).
  const loopsByHeader = new Map<number, { body: Set<number>; backs: Set<number> }>();
  for (let i = 0; i < rawLoops.length; i++) {
    const lp = rawLoops[i] as NaturalLoop;
    let agg = loopsByHeader.get(lp.header);
    if (agg === undefined) {
      agg = { body: new Set<number>(), backs: new Set<number>() };
      loopsByHeader.set(lp.header, agg);
    }
    for (let b = 0; b < lp.body.length; b++) agg.body.add(lp.body[b] as number);
    for (let b = 0; b < lp.backs.length; b++) agg.backs.add(lp.backs[b] as number);
  }
  const headerIndices: number[] = [];
  for (const h of loopsByHeader.keys()) headerIndices.push(h);
  headerIndices.sort((a, b) => (insns[a] as DecodedInsn).offset - (insns[b] as DecodedInsn).offset);

  // Build `reg_bindings` and `ret_bindings`.
  const abiParamRegs = opts.target === "linux-aarch64" ? AAPCS64_PARAM_REGS : SYSV_X64_PARAM_REGS;
  const defaultRetBase = opts.target === "linux-aarch64" ? "x0" : "rax";
  const regBindings: Record<string, string> = {};
  const retBindings: Record<string, string> = {};
  const boundRegsByParam = new Map<string, { reg: string; base: string; sort: SpecSort }>();

  if (opts.spec !== null) {
    const usedBases = new Set<string>();
    for (let i = 0; i < opts.spec.params.length; i++) {
      const p = opts.spec.params[i] as RoutineSpec["params"][number];
      const sort: SpecSort = p.kind === "int" ? p.sort : "u64";
      let chosenBase: string | null = null;
      if (p.abiReg !== undefined) {
        chosenBase = canonicalBase(opts.target, p.abiReg);
      }
      if (chosenBase === null) {
        for (let a = 0; a < abiParamRegs.length; a++) {
          const cand = abiParamRegs[a] as string;
          if (!usedBases.has(cand)) {
            chosenBase = cand;
            break;
          }
        }
      }
      if (chosenBase !== null) {
        usedBases.add(chosenBase);
        const reg = subRegForTarget(opts.target, chosenBase, sort);
        regBindings[p.name] = reg;
        boundRegsByParam.set(p.name, { reg, base: chosenBase, sort });
      }
    }
    const retRegsOrder: readonly string[] =
      opts.target === "linux-x86_64"
        ? ["rax", "rdx", "rcx", "r8", "r9", "r10", "r11"]
        : ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
    const boolRetFlags: readonly string[] =
      opts.target === "linux-aarch64" ? ["c", "z", "n", "v"] : ["cf", "zf", "sf", "of"];
    const usedRetLocs = new Set<string>();
    for (let i = 0; i < opts.spec.returns.length; i++) {
      const r = opts.spec.returns[i] as RoutineSpec["returns"][number];
      if (r.sort === "bool" && r.abiReg === undefined) {
        let chosenFlag: string | null = null;
        for (let fi = 0; fi < boolRetFlags.length; fi++) {
          const fl = boolRetFlags[fi] as string;
          if (!usedRetLocs.has(fl)) {
            chosenFlag = fl;
            break;
          }
        }
        if (chosenFlag !== null) {
          usedRetLocs.add(chosenFlag);
          retBindings[r.name] = chosenFlag;
          continue;
        }
      }
      let retBase: string | null = null;
      if (r.abiReg !== undefined) {
        retBase = canonicalBase(opts.target, r.abiReg) ?? defaultRetBase;
      } else {
        for (let ri = 0; ri < retRegsOrder.length; ri++) {
          const cand = retRegsOrder[ri] as string;
          if (!usedRetLocs.has(cand)) {
            retBase = cand;
            break;
          }
        }
      }
      if (retBase !== null) {
        usedRetLocs.add(retBase);
        retBindings[r.name] = subRegForTarget(opts.target, retBase, r.sort);
      }
    }
  } else if (opts.contract !== null) {
    for (let i = 0; i < opts.contract.abi.params.length; i++) {
      const cp = opts.contract.abi.params[i] as RoutineContract["abi"]["params"][number];
      regBindings[cp.name] = cp.reg;
    }
    for (let i = 0; i < opts.contract.abi.returns.length; i++) {
      const cr = opts.contract.abi.returns[i] as RoutineContract["abi"]["returns"][number];
      retBindings[cr.name] = cr.reg;
    }
  } else if (ver.ok && opts.target === "linux-x86_64") {
    const inferred = inferContract(opts.bytes, { profile });
    if (inferred.ok) {
      for (let i = 0; i < inferred.contract.abi.params.length; i++) {
        const cp = inferred.contract.abi.params[i] as RoutineContract["abi"]["params"][number];
        regBindings[cp.name] = cp.reg;
      }
      for (let i = 0; i < inferred.contract.abi.returns.length; i++) {
        const cr = inferred.contract.abi.returns[i] as RoutineContract["abi"]["returns"][number];
        retBindings[cr.name] = cr.reg;
      }
    } else {
      retBindings["res"] = defaultRetBase;
    }
  } else {
    retBindings["res"] = defaultRetBase;
  }

  // Synthesize loop cutpoint invariants and summaries.
  const invariants: ScaffoldInvariantJson[] = [];
  const loopSummaries: ScaffoldLoopSummary[] = [];

  for (let i = 0; i < headerIndices.length; i++) {
    const hIdx = headerIndices[i] as number;
    const hInsn = insns[hIdx] as DecodedInsn;
    const hOff = hInsn.offset;
    const hHex = "0x" + hOff.toString(16);
    const agg = loopsByHeader.get(hIdx)!;

    const bodyIndices: number[] = [];
    for (const idx of agg.body) bodyIndices.push(idx);
    bodyIndices.sort((a, b) => a - b);

    const preHeaderIndices: number[] = [];
    for (let idx = 0; idx < hIdx; idx++) {
      if (!agg.body.has(idx)) preHeaderIndices.push(idx);
    }

    const writtenInBody = collectWrittenBases(opts.target, insns, bodyIndices);
    const writtenBeforeHeader = collectWrittenBases(opts.target, insns, preHeaderIndices);
    const writtenSorted: string[] = [];
    for (const r of writtenInBody) writtenSorted.push(r);
    writtenSorted.sort();

    const backIdxList: number[] = [];
    const backEdges: string[] = [];
    for (const bIdx of agg.backs) {
      backIdxList.push(bIdx);
      backEdges.push("0x" + (insns[bIdx] as DecodedInsn).offset.toString(16));
    }
    backEdges.sort();

    const conjuncts: ScaffoldExprJson[] = [];
    const preservedParamRegs: string[] = [];
    if (opts.spec !== null) {
      for (let p = 0; p < opts.spec.params.length; p++) {
        const sp = opts.spec.params[p] as RoutineSpec["params"][number];
        const info = boundRegsByParam.get(sp.name);
        if (info === undefined) continue;
        if (!writtenInBody.has(info.base) && !writtenBeforeHeader.has(info.base)) {
          preservedParamRegs.push(info.reg);
          conjuncts.push({
            op: "eq",
            a: { op: "reg", name: info.reg, sort: hintSortForParam(info.sort) },
            b: { op: "param", name: sp.name },
          });
        }
      }
    }

    const counter = inferLoopCounter(opts.target, insns, cfgRes.ok ? cfgRes.cfg : null, bodyIndices, backIdxList);
    let ranking: ScaffoldExprJson | null = null;
    if (counter !== null) {
      if (counter.direction === "down") {
        ranking = { op: "reg", name: counter.reg64, sort: "u64" };
        // If the counter register matches a u64 param untouched before the header, seed `reg <= param`.
        if (opts.spec !== null && !writtenBeforeHeader.has(counter.reg64)) {
          for (const [pName, info] of boundRegsByParam) {
            if (info.base === counter.reg64 && info.sort === "u64") {
              conjuncts.push({
                op: "ule",
                a: { op: "reg", name: counter.reg64, sort: "u64" },
                b: { op: "param", name: pName },
              });
              break;
            }
          }
        }
      } else {
        const boundParam = findBoundParamForCountup(opts.spec, boundRegsByParam, counter.reg64);
        if (boundParam !== null) {
          ranking = {
            op: "sub",
            a: { op: "param", name: boundParam },
            b: { op: "reg", name: counter.reg64, sort: "u64" },
          };
          conjuncts.push({
            op: "ule",
            a: { op: "reg", name: counter.reg64, sort: "u64" },
            b: { op: "param", name: boundParam },
          });
        }
      }
    }

    const invExpr: ScaffoldExprJson =
      conjuncts.length === 0
        ? { op: "lit", sort: "bool", v: true }
        : conjuncts.length === 1
          ? (conjuncts[0] as ScaffoldExprJson)
          : { op: "and", args: conjuncts };

    invariants.push({
      label: "loop_" + hOff.toString(16),
      offset: hHex,
      expr: invExpr,
      ranking,
    });

    loopSummaries.push({
      header_offset: hOff,
      header_hex: hHex,
      body_insn_count: bodyIndices.length,
      back_edges: backEdges,
      written_regs: writtenSorted,
      preserved_param_regs: preservedParamRegs,
      inferred_counter_reg: counter !== null ? counter.reg64 : null,
      inferred_direction: counter !== null ? counter.direction : null,
    });
  }

  const hints: ScaffoldHintsJson = {
    schema: HINTS_SCHEMA,
    target: opts.target,
    reg_bindings: regBindings,
    ret_bindings: retBindings,
    invariants,
    ...(invariants.length > 0 && !hasMemStore ? { auto_frame: true } : {}),
  };

  return {
    ok: true,
    report: {
      schema: PROVE_SCAFFOLD_SCHEMA,
      ok: true,
      hints,
      analysis: {
        target: opts.target,
        profile: profile.id,
        code_bytes: opts.bytes.length,
        insn_count: insns.length,
        code_sha256: sha256Bytes(opts.bytes),
        verified_leaf: verifiedLeaf,
        verify_code: verifyCode,
        stack_bytes: stackBytes,
        has_mem_store: hasMemStore,
        loops: loopSummaries,
      },
    },
  };
}
