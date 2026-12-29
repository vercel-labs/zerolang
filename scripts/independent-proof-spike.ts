/**
 * Step 10 independent proof-check spike runner across the 3 canonical x86-64 fixtures:
 *   1. `0grep-is_ascii_word_byte`
 *   2. `0grep-count_lf_scalar`
 *   3. `core-memchr`
 *
 * Usage:
 *   node scripts/independent-proof-spike.ts [--json] [--timeout-ms <n>] [--rare-file <path>]
 */
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { canonicalJsonValue } from "../src/catalog/json.ts";
import { readBundleContractJson } from "../src/catalog/validate.ts";

import {
  checkVcReduction,
  emitLeanBvDecideModule,
  emitX64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  probeCvc5AndCarcara,
  probeLean,
  resolveSolver,
  runCvc5CarcaraCheck,
  runLeanBvDecideCheck,
  runSmt2,
} from "../src/experimental/prove/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

type FixtureSpec = {
  name: string;
  hexPath: string;
  specPath: string;
  hintsPath: string;
  contractPath: string | null;
};

type VcRow = {
  fixture: string;
  vc: string;
  queryKind: "orig" | "qf";
  fragment: string;
  z3: string;
  z3Ms: number;
  cvc5Tr: string;
  carcaraTr: string;
  holesTr: number;
  bbTr: number;
  cvc5Dsl: string;
  carcaraDsl: string;
  holesDsl: number;
  bbDsl: number;
  leanBare: string;
  leanBareMs: number;
  leanAck: string;
  leanAckMs: number;
};

const ROOT = resolve(".");
const FIXTURES: readonly FixtureSpec[] = [
  {
    name: "0grep-is_ascii_word_byte",
    hexPath: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
    specPath: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json",
    hintsPath: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json",
    contractPath: null,
  },
  {
    name: "0grep-count_lf_scalar",
    hexPath: "test/experimental/fixtures/prove/0grep-count_lf_scalar.hex",
    specPath: "test/experimental/fixtures/prove/0grep-count_lf_scalar.spec.json",
    hintsPath: "test/experimental/fixtures/prove/0grep-count_lf_scalar.x86_64.proof.json",
    contractPath: null,
  },
  {
    name: "core-memchr",
    hexPath: "catalog/core/memchr@0.0.0/x86_64/code.hex",
    specPath: "test/experimental/fixtures/prove/core-memchr.spec.json",
    hintsPath: "test/experimental/fixtures/prove/core-memchr.x86_64.proof.json",
    contractPath: "catalog/core/memchr@0.0.0/x86_64",
  },
];

function main(): void {
  const args = process.argv.slice(2);
  let asJson = false;
  let timeoutMs = 15_000;
  let rareFile: string | null = null;
  let skipCvc5 = false;
  let skipLean = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--json") asJson = true;
    else if (a === "--skip-cvc5") skipCvc5 = true;
    else if (a === "--skip-lean") skipLean = true;
    else if (a === "--timeout-ms" && i + 1 < args.length) {
      timeoutMs = Number(args[++i]);
    } else if (a === "--rare-file" && i + 1 < args.length) {
      rareFile = args[++i] as string;
    }
  }

  const z3Info = resolveSolver("z3");
  const cc = probeCvc5AndCarcara();
  const leanVer = probeLean();
  const rows: VcRow[] = [];

  for (const fx of FIXTURES) {
    let contractRaw: string | null = null;
    if (fx.contractPath !== null) {
      const cRes = readBundleContractJson(join(ROOT, fx.contractPath));
      if (!cRes.ok) throw new Error(`${fx.name} contract read failed: ${cRes.message}`);
      contractRaw = canonicalJsonValue(cRes.value);
    }
    const sp = parseAndValidateSpec(readFileSync(join(ROOT, fx.specPath), "utf8"), contractRaw);
    if (sp.ok === false) throw new Error(`${fx.name}: ${sp.message}`);
    const hi = parseProofHints(readFileSync(join(ROOT, fx.hintsPath), "utf8"), sp.spec);
    if (hi.ok === false) throw new Error(`${fx.name}: ${hi.message}`);
    const hx = parseHexInput(readFileSync(join(ROOT, fx.hexPath), "utf8"));
    if (hx.ok === false) throw new Error(`${fx.name}: ${hx.error.message}`);
    const em = emitX64ProofVcs(hx.bytes, sp.spec, hi.hints);
    if (em.ok === false) throw new Error(`${fx.name}: ${em.message}`);

    for (const vc of em.vcs) {
      if (vc.kind !== "proof") continue;
      const queries: { kind: "orig" | "qf"; smt2: string }[] = [{ kind: "orig", smt2: vc.smt2 }];
      if (vc.qfSmt2 !== undefined && checkVcReduction(vc.smt2, [vc.qfSmt2]).ok) {
        queries.push({ kind: "qf", smt2: vc.qfSmt2 });
      }
      for (const q of queries) {
        const thmBase = `vc_${fx.name.replace(/[^A-Za-z0-9_]/g, "_")}_${vc.name}_${q.kind}`;
        const emittedLean = emitLeanBvDecideModule(thmBase, q.smt2, "bare");
        const fragment = emittedLean.ok ? emittedLean.fragment : "unsupported";

        let z3Status = "unavailable";
        let z3Ms = 0;
        if (z3Info.ok) {
          const zr = runSmt2(z3Info.solver, q.smt2, timeoutMs);
          z3Status = zr.status;
          z3Ms = zr.ms;
        }

        const tr =
          !skipCvc5 && cc.cvc5 !== null && cc.carcara !== null
            ? runCvc5CarcaraCheck(q.smt2, { granularity: "theory-rewrite", timeoutMs })
            : null;
        const dsl =
          !skipCvc5 && cc.cvc5 !== null && cc.carcara !== null
            ? runCvc5CarcaraCheck(q.smt2, { granularity: "dsl-rewrite", rareFile, timeoutMs })
            : null;
        const lb =
          !skipLean && leanVer !== null
            ? runLeanBvDecideCheck(`${thmBase}_bare`, q.smt2, { mode: "bare", timeoutMs })
            : null;
        const la =
          !skipLean && leanVer !== null && fragment === "qf-uf-array"
            ? runLeanBvDecideCheck(`${thmBase}_ack`, q.smt2, { mode: "ackermann", timeoutMs })
            : null;

        rows.push({
          fixture: fx.name,
          vc: vc.name,
          queryKind: q.kind,
          fragment,
          z3: z3Status,
          z3Ms,
          cvc5Tr: tr !== null ? tr.cvc5Status : "unavailable",
          carcaraTr: tr !== null ? tr.carcaraVerdict : "unavailable",
          holesTr: tr !== null && tr.audit !== null ? tr.audit.holeCount : 0,
          bbTr: tr !== null && tr.audit !== null ? tr.audit.bvBitblastStepCount : 0,
          cvc5Dsl: dsl !== null ? dsl.cvc5Status : "unavailable",
          carcaraDsl: dsl !== null ? dsl.carcaraVerdict : "unavailable",
          holesDsl: dsl !== null && dsl.audit !== null ? dsl.audit.holeCount : 0,
          bbDsl: dsl !== null && dsl.audit !== null ? dsl.audit.bvBitblastStepCount : 0,
          leanBare: lb !== null ? lb.status : "unavailable",
          leanBareMs: lb !== null ? lb.ms : 0,
          leanAck: la !== null ? la.status : fragment === "pure-qfbv" ? (lb !== null ? lb.status : "unavailable") : "n/a",
          leanAckMs: la !== null ? la.ms : fragment === "pure-qfbv" ? (lb !== null ? lb.ms : 0) : 0,
        });
      }
    }
  }

  const origRows = rows.filter((r) => r.queryKind === "orig");
  const summary = {
    tools: {
      z3: z3Info.ok ? z3Info.version : null,
      cvc5: cc.cvc5,
      carcara: cc.carcara,
      lean: leanVer,
      rareFile,
    },
    origProofVcs: origRows.length,
    z3OrigUnsat: origRows.filter((r) => r.z3 === "unsat").length,
    carcaraTheoryRewriteHoleFree: origRows.filter((r) => r.carcaraTr === "valid" && r.holesTr === 0).length,
    carcaraDslRewriteHoleFree: origRows.filter((r) => r.carcaraDsl === "valid" && r.holesDsl === 0).length,
    leanBareProvedOrig: origRows.filter((r) => r.leanBare === "proved").length,
    leanAckProvedOrigOrQf: origRows.filter((o) => {
      if (o.leanBare === "proved") return true;
      const qf = rows.find((r) => r.fixture === o.fixture && r.vc === o.vc && r.queryKind === "qf");
      return qf !== undefined && qf.leanAck === "proved";
    }).length,
    rows,
  };

  if (asJson) {
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
    return;
  }

  process.stdout.write(`Tools: z3=${String(summary.tools.z3)} | cvc5=${String(summary.tools.cvc5)} | carcara=${String(summary.tools.carcara)} | lean=${String(summary.tools.lean)}\n`);
  process.stdout.write(`Summary (${String(summary.origProofVcs)} proof VCs across 3 fixtures):\n`);
  process.stdout.write(`  z3 unsat (orig):                       ${String(summary.z3OrigUnsat)}/${String(summary.origProofVcs)}\n`);
  process.stdout.write(`  cvc5->carcara hole-free (theory-rw):   ${String(summary.carcaraTheoryRewriteHoleFree)}/${String(summary.origProofVcs)}\n`);
  process.stdout.write(`  cvc5->carcara hole-free (dsl-rw):      ${String(summary.carcaraDslRewriteHoleFree)}/${String(summary.origProofVcs)}\n`);
  process.stdout.write(`  lean bv_decide bare (orig):            ${String(summary.leanBareProvedOrig)}/${String(summary.origProofVcs)}\n`);
  process.stdout.write(`  lean bv_decide + Ackermann (orig/qf):  ${String(summary.leanAckProvedOrigOrQf)}/${String(summary.origProofVcs)}\n\n`);
  for (const r of rows) {
    process.stdout.write(
      `  ${r.fixture} / ${r.vc} [${r.queryKind}] (${r.fragment}): ` +
      `z3=${r.z3}(${String(r.z3Ms)}ms) ` +
      `carcara-tr=${r.carcaraTr}(h=${String(r.holesTr)},bb=${String(r.bbTr)}) ` +
      `carcara-dsl=${r.carcaraDsl}(h=${String(r.holesDsl)},bb=${String(r.bbDsl)}) ` +
      `lean-bare=${r.leanBare}(${String(r.leanBareMs)}ms) ` +
      `lean-ack=${r.leanAck}(${String(r.leanAckMs)}ms)\n`,
    );
  }
}

main();
