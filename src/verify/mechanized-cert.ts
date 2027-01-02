/**
 * End-to-end `mechanized_certified` vs `kernel_checked` fragment verification orchestrator
 * (`P1.1` / `A2-05`, `A2-12`, `A2-13`, `A2-14`, `FB2-02`, `FB2-03`, `FB2-12`).
 *
 * Composes:
 *   1. Whitelisted fragment admission (`classifyX64ScalarLeafFragment`),
 *   2. Formal ISA reference grade gate (`evaluateIsaReferenceCoverage`),
 *   3. Exact VC-set bijection + floating-point cap + cache-hit refusal,
 *   4. Canonical DIMACS CNF round-trip (`parseDimacsCnf(serializeDimacsCnf(C)) === C`) +
 *      in-process LRAT RUP defense-in-depth check (`verifyLratProof`),
 *   5. Pinned `zerolang-hol-checker-lock-v1` lockfile verification (symlink/FIFO-hardened),
 *   6. Isolated external checker execution (`runExternalProofChecker` with `allowCache: false`).
 *
 * Honesty invariant (`FB2-03`):
 *   `mechanized_certified:<fragment_id>` is awarded ONLY when `lockfile.checker_origin ===
 *   "hol4_cakeml_compiled"` with `backend` in `{"cake_lpr", "cake_lsr"}` and pinned 40-hex
 *   `hol4_commit` + `cakeml_commit`. Unproved native checkers (`checker_origin: "unproved_native"`)
 *   NEVER earn `mechanized_certified`: they fail closed when `requireMechanizedCertified: true`
 *   and otherwise honestly report `kernel_checked`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { asObj, asString, objGet, parseJson } from "../catalog/json.ts";
import {
  ARM64_SCALAR_LEAF_V1_ID,
  classifyCertifiedFragment,
  getCertifiedFragmentSpec,
  X64_SCALAR_LEAF_V1_ID,
} from "./certified-fragments.ts";
import {
  computeDimacsCnfSha256,
  parseDimacsCnf,
  serializeDimacsCnf,
  verifyLratProof,
  type DimacsCnf,
} from "./dimacs-lrat.ts";
import {
  runExternalProofChecker,
  type CertifiedCheckerSpec,
} from "./external-proof-checker.ts";
import {
  evaluateIsaReferenceCoverage,
  type IsaReferenceArch,
} from "./isa-reference.ts";

export const HOL_CHECKER_LOCK_SCHEMA = "zerolang-hol-checker-lock-v1";

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const GIT_SHA_RE = /^[0-9a-f]{40}$/;
const MAX_LOCKFILE_BYTES = 256 * 1024;
const HOST_O_NOFOLLOW: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const HOST_O_NONBLOCK: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;

export type HolCheckerOrigin = "hol4_cakeml_compiled" | "unproved_native";
export type HolCheckerBackend = "cake_lpr" | "cake_lsr" | "lrat_c_ref";

export type HolCheckerLockfile = {
  readonly schema: typeof HOL_CHECKER_LOCK_SCHEMA;
  readonly checker_id: string;
  readonly checker_origin: HolCheckerOrigin;
  readonly backend: HolCheckerBackend;
  readonly fragment_id: string;
  readonly theory_digest: string;
  readonly binary_sha256: string;
  readonly basis_ffi_sha256: string;
  readonly hol4_commit: string | null;
  readonly cakeml_commit: string | null;
};

export type MechanizedVcProofItem = {
  readonly vcId: string;
  readonly smt2Text: string;
  readonly cnfText: string;
  readonly expectedCnfSha256: string;
  readonly lratText: string;
  readonly cacheHit?: boolean;
};

export type MechanizedCertRequest = {
  readonly isaArch: IsaReferenceArch;
  readonly usedExtensions: readonly string[];
  readonly bytes: readonly number[];
  readonly expectedVcIds: readonly string[];
  readonly vcs: readonly MechanizedVcProofItem[];
  readonly checkerSpec: CertifiedCheckerSpec;
  readonly requireMechanizedCertified: boolean;
  /** Optional explicit whitelisted fragment ID (`x64-scalar-leaf-v1`/`v2`, `arm64-scalar-leaf-v1`/`v2`). Defaults to the architecture's `-v1` fragment. */
  readonly fragmentId?: string;
};

export type VerifiedVcRecord = {
  readonly vcId: string;
  readonly vcSha256: string;
  readonly cnfSha256: string;
  readonly proofSha256: string;
  readonly lratStepsChecked: number;
};

export type MechanizedCertResult =
  | {
      readonly ok: true;
      readonly assuranceLevel: "mechanized_certified" | "kernel_checked";
      readonly assuranceFact: string;
      readonly fragmentId: string;
      readonly theoryDigest: string;
      readonly checkerOrigin: HolCheckerOrigin;
      readonly backend: HolCheckerBackend;
      readonly binarySha256: string;
      readonly lockfileSha256: string;
      readonly basisFfiSha256: string;
      readonly verifiedVcs: readonly VerifiedVcRecord[];
    }
  | {
      readonly ok: false;
      readonly status: "unsupported" | "rejected";
      readonly code: string;
      readonly message: string;
      readonly premises?: readonly string[];
    };

function sha256Text(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function smtUsesFloatingPoint(smt2: string): boolean {
  return (
    /\bFloatingPoint\b/.test(smt2) ||
    /\bFloat(?:16|32|64|128)\b/.test(smt2) ||
    /\bRoundingMode\b/.test(smt2) ||
    /\bfp\.[a-zA-Z0-9_]+\b/.test(smt2)
  );
}

type SExpr =
  | { readonly kind: "atom"; readonly value: string }
  | { readonly kind: "list"; readonly items: readonly SExpr[] };

const MAX_SMT2_BYTES = 16 * 1024 * 1024;
const MAX_SEXPR_DEPTH = 64;

function parseSmtSExprs(smt2: string): { readonly ok: true; readonly forms: readonly SExpr[] } | { readonly ok: false; readonly message: string } {
  if (Buffer.byteLength(smt2, "utf8") > MAX_SMT2_BYTES) {
    return { ok: false, message: `SMT-LIB input exceeds ${String(MAX_SMT2_BYTES)} byte cap` };
  }
  const tokens: string[] = [];
  let i = 0;
  while (i < smt2.length) {
    const ch = smt2[i]!;
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      i += 1;
      continue;
    }
    if (ch === ";") {
      while (i < smt2.length && smt2[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push(ch);
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "|") {
      return { ok: false, message: "quoted strings/symbols are not supported in certified CNF SMT-LIB" };
    }
    const start = i;
    while (i < smt2.length) {
      const c = smt2[i]!;
      if (c === " " || c === "\t" || c === "\r" || c === "\n" || c === "(" || c === ")" || c === ";") break;
      i += 1;
    }
    tokens.push(smt2.slice(start, i));
  }

  let pos = 0;
  const parseOne = (
    depth: number,
  ): { readonly ok: true; readonly node: SExpr } | { readonly ok: false; readonly message: string } => {
    if (depth > MAX_SEXPR_DEPTH) {
      return { ok: false, message: `SMT-LIB nesting depth exceeds ${String(MAX_SEXPR_DEPTH)}` };
    }
    if (pos >= tokens.length) return { ok: false, message: "unexpected EOF in SMT-LIB" };
    const tok = tokens[pos++]!;
    if (tok === ")") return { ok: false, message: "unmatched ')' in SMT-LIB" };
    if (tok !== "(") return { ok: true, node: { kind: "atom", value: tok } };
    const items: SExpr[] = [];
    while (pos < tokens.length && tokens[pos] !== ")") {
      const sub = parseOne(depth + 1);
      if (!sub.ok) return sub;
      items.push(sub.node);
    }
    if (pos >= tokens.length || tokens[pos] !== ")") {
      return { ok: false, message: "unclosed '(' in SMT-LIB" };
    }
    pos += 1;
    return { ok: true, node: { kind: "list", items } };
  };

  const forms: SExpr[] = [];
  while (pos < tokens.length) {
    const f = parseOne(0);
    if (!f.ok) return f;
    forms.push(f.node);
  }
  return { ok: true, forms };
}

function parseSmtLiteral(expr: SExpr, varMap: ReadonlyMap<string, number>): number | null {
  if (expr.kind === "atom") {
    const id = varMap.get(expr.value);
    return id !== undefined ? id : null;
  }
  if (
    expr.items.length === 2 &&
    expr.items[0]!.kind === "atom" &&
    expr.items[0]!.value === "not" &&
    expr.items[1]!.kind === "atom"
  ) {
    const id = varMap.get(expr.items[1]!.value);
    return id !== undefined ? -id : null;
  }
  return null;
}

/**
 * Independently derives the canonical DIMACS CNF directly from propositional CNF SMT-LIB
 * assertions (`(declare-const p Bool)` / `(assert (or ...))`) so a caller can NEVER pair a
 * satisfiable or unrelated SMT VC with a valid refutation of a different CNF.
 * Any non-CNF or unmodeled SMT theory construct fails closed.
 */
export function deriveDimacsCnfFromSmt2(
  smt2Text: string,
): { readonly ok: true; readonly cnf: DimacsCnf; readonly canonicalCnfText: string } | { readonly ok: false; readonly message: string } {
  const parsed = parseSmtSExprs(smt2Text);
  if (!parsed.ok) return parsed;

  const varMap = new Map<string, number>();
  const clauses: number[][] = [];
  let sawCheckSat = false;

  for (let i = 0; i < parsed.forms.length; i++) {
    const form = parsed.forms[i]!;
    if (form.kind !== "list" || form.items.length === 0 || form.items[0]!.kind !== "atom") {
      return { ok: false, message: "top-level SMT-LIB form must be a command list" };
    }
    const items = form.items;
    const cmd = items[0]!.kind === "atom" ? items[0]!.value : "";
    if (sawCheckSat) {
      if (cmd === "exit") {
        if (items.length !== 1) return { ok: false, message: "invalid exit command" };
        if (i !== parsed.forms.length - 1) {
          return { ok: false, message: "no SMT-LIB commands may follow (exit)" };
        }
        continue;
      }
      return { ok: false, message: `command '${cmd}' is forbidden after (check-sat)` };
    }
    if (cmd === "set-logic") {
      if (items.length !== 2 || items[1]!.kind !== "atom") {
        return { ok: false, message: "invalid set-logic command" };
      }
      continue;
    }
    if (cmd === "declare-const") {
      const n1 = items.length === 3 ? items[1]! : null;
      const n2 = items.length === 3 ? items[2]! : null;
      if (n1 === null || n2 === null || n1.kind !== "atom" || n2.kind !== "atom" || n2.value !== "Bool") {
        return { ok: false, message: "certified SMT-to-CNF binding only admits Bool declare-const symbols" };
      }
      const name = n1.value;
      if (name === "true" || name === "false" || varMap.has(name)) {
        return { ok: false, message: `duplicate or reserved Bool symbol '${name}'` };
      }
      varMap.set(name, varMap.size + 1);
      continue;
    }
    if (cmd === "declare-fun") {
      const n1 = items.length === 4 ? items[1]! : null;
      const n2 = items.length === 4 ? items[2]! : null;
      const n3 = items.length === 4 ? items[3]! : null;
      if (
        n1 === null ||
        n2 === null ||
        n3 === null ||
        n1.kind !== "atom" ||
        n2.kind !== "list" ||
        n2.items.length !== 0 ||
        n3.kind !== "atom" ||
        n3.value !== "Bool"
      ) {
        return { ok: false, message: "certified SMT-to-CNF binding only admits nullary Bool declare-fun symbols" };
      }
      const name = n1.value;
      if (name === "true" || name === "false" || varMap.has(name)) {
        return { ok: false, message: `duplicate or reserved Bool symbol '${name}'` };
      }
      varMap.set(name, varMap.size + 1);
      continue;
    }
    if (cmd === "assert") {
      if (items.length !== 2) return { ok: false, message: "invalid assert arity" };
      const body = items[1]!;
      if (body.kind === "atom" && body.value === "false") {
        clauses.push([]);
        continue;
      }
      if (
        body.kind === "list" &&
        body.items.length >= 2 &&
        body.items[0]!.kind === "atom" &&
        body.items[0]!.value === "or"
      ) {
        const cl: number[] = [];
        for (let k = 1; k < body.items.length; k++) {
          const lit = parseSmtLiteral(body.items[k]!, varMap);
          if (lit === null) {
            return { ok: false, message: "assert (or ...) contains non-literal or undeclared Bool symbol" };
          }
          cl.push(lit);
        }
        clauses.push(cl);
        continue;
      }
      const unitLit = parseSmtLiteral(body, varMap);
      if (unitLit !== null) {
        clauses.push([unitLit]);
        continue;
      }
      return { ok: false, message: "assert body is outside verified propositional CNF lowering subset" };
    }
    if (cmd === "check-sat") {
      if (items.length !== 1) return { ok: false, message: "invalid check-sat command" };
      sawCheckSat = true;
      continue;
    }
    if (cmd === "exit") {
      return { ok: false, message: "(exit) cannot appear before (check-sat)" };
    }
    return { ok: false, message: `unsupported SMT-LIB command '${cmd}' in certified CNF binding` };
  }

  if (!sawCheckSat || clauses.length === 0) {
    return { ok: false, message: "certified SMT-LIB VC must contain at least one clause assertion and (check-sat)" };
  }
  const cnf: DimacsCnf = { numVars: varMap.size, clauses };
  return { ok: true, cnf, canonicalCnfText: serializeDimacsCnf(cnf) };
}

export function parseHolCheckerLockfile(
  rawJson: string,
): { readonly ok: true; readonly lock: HolCheckerLockfile } | { readonly ok: false; readonly message: string } {
  const jp = parseJson(rawJson, MAX_LOCKFILE_BYTES);
  if (!jp.ok) return { ok: false, message: `lockfile JSON parse error: ${jp.message}` };
  const obj = asObj(jp.value);
  if (obj === null) return { ok: false, message: "lockfile root must be a JSON object" };

  const schema = asString(objGet(obj, "schema"));
  if (schema !== HOL_CHECKER_LOCK_SCHEMA) {
    return { ok: false, message: `unsupported lockfile schema '${String(schema)}'` };
  }
  const checker_id = asString(objGet(obj, "checker_id"));
  const checker_origin = asString(objGet(obj, "checker_origin"));
  const backend = asString(objGet(obj, "backend"));
  const fragment_id = asString(objGet(obj, "fragment_id"));
  const theory_digest = asString(objGet(obj, "theory_digest"));
  const binary_sha256 = asString(objGet(obj, "binary_sha256"));
  const basis_ffi_sha256 = asString(objGet(obj, "basis_ffi_sha256"));

  if (checker_id === null || checker_id.trim().length === 0) {
    return { ok: false, message: "lockfile checker_id must be a non-empty string" };
  }
  if (checker_origin !== "hol4_cakeml_compiled" && checker_origin !== "unproved_native") {
    return { ok: false, message: `invalid checker_origin '${String(checker_origin)}'` };
  }
  if (backend !== "cake_lpr" && backend !== "cake_lsr" && backend !== "lrat_c_ref") {
    return { ok: false, message: `invalid backend '${String(backend)}'` };
  }
  if (fragment_id === null || fragment_id.trim().length === 0) {
    return { ok: false, message: "lockfile fragment_id must be a non-empty string" };
  }
  if (theory_digest === null || !SHA256_RE.test(theory_digest)) {
    return { ok: false, message: "lockfile theory_digest must be sha256:<64-hex>" };
  }
  if (binary_sha256 === null || !SHA256_RE.test(binary_sha256)) {
    return { ok: false, message: "lockfile binary_sha256 must be sha256:<64-hex>" };
  }
  if (basis_ffi_sha256 === null || !SHA256_RE.test(basis_ffi_sha256)) {
    return { ok: false, message: "lockfile basis_ffi_sha256 must be sha256:<64-hex>" };
  }

  const hol4Val = objGet(obj, "hol4_commit");
  const cakemlVal = objGet(obj, "cakeml_commit");
  const hol4_commit = hol4Val === null || hol4Val === undefined ? null : asString(hol4Val);
  const cakeml_commit = cakemlVal === null || cakemlVal === undefined ? null : asString(cakemlVal);

  if (checker_origin === "hol4_cakeml_compiled") {
    if (backend !== "cake_lpr" && backend !== "cake_lsr") {
      return { ok: false, message: "hol4_cakeml_compiled lockfile requires cake_lpr or cake_lsr backend" };
    }
    if (hol4_commit === null || !GIT_SHA_RE.test(hol4_commit)) {
      return { ok: false, message: "hol4_cakeml_compiled lockfile requires 40-hex hol4_commit" };
    }
    if (cakeml_commit === null || !GIT_SHA_RE.test(cakeml_commit)) {
      return { ok: false, message: "hol4_cakeml_compiled lockfile requires 40-hex cakeml_commit" };
    }
  } else {
    if (hol4_commit !== null && !GIT_SHA_RE.test(hol4_commit)) {
      return { ok: false, message: "invalid hol4_commit format" };
    }
    if (cakeml_commit !== null && !GIT_SHA_RE.test(cakeml_commit)) {
      return { ok: false, message: "invalid cakeml_commit format" };
    }
  }

  return {
    ok: true,
    lock: {
      schema: HOL_CHECKER_LOCK_SCHEMA,
      checker_id,
      checker_origin,
      backend,
      fragment_id,
      theory_digest,
      binary_sha256,
      basis_ffi_sha256,
      hol4_commit,
      cakeml_commit,
    },
  };
}

function readLockfileRegularNoFollow(
  path: string,
): { readonly ok: true; readonly text: string; readonly sha256: string } | { readonly ok: false; readonly message: string } {
  if (path.length === 0 || path.includes("\0")) {
    return { ok: false, message: "invalid lockfile path" };
  }
  let lst;
  try {
    lst = lstatSync(path);
  } catch {
    return { ok: false, message: `lockfile not found: '${path}'` };
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    return { ok: false, message: `lockfile must be a non-symlink regular file: '${path}'` };
  }
  let fd = -1;
  try {
    fd = openSync(path, constants.O_RDONLY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK);
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.size > MAX_LOCKFILE_BYTES || (process.platform !== "win32" && (fst.mode & 0o002) !== 0)) {
      return { ok: false, message: "lockfile failed regular-file, mode, or size check" };
    }
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(16_384);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      total += n;
      if (total > MAX_LOCKFILE_BYTES) {
        return { ok: false, message: "lockfile exceeded max size while reading" };
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    const full = Buffer.concat(chunks);
    const sha = "sha256:" + createHash("sha256").update(full).digest("hex");
    return { ok: true, text: full.toString("utf8"), sha256: sha };
  } catch (err) {
    return { ok: false, message: err instanceof Error ? err.message : String(err) };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function writeReadOnlyFile(path: string, text: string): void {
  const bytes = Buffer.from(text, "utf8");
  const fd = openSync(
    path,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | HOST_O_NOFOLLOW,
    0o600,
  );
  try {
    let off = 0;
    while (off < bytes.length) {
      off += writeSync(fd, bytes, off, bytes.length - off);
    }
  } finally {
    closeSync(fd);
  }
  chmodSync(path, 0o400);
}

/**
 * Verifies a routine's VC + LRAT proof bundle end-to-end against a whitelisted certified
 * fragment, formal ISA reference grade, exact VC bijection, canonical DIMACS/LRAT check,
 * pinned lockfile origin, and isolated external proof checker execution.
 */
export function verifyMechanizedFragmentBundle(req: MechanizedCertRequest): MechanizedCertResult {
  // 1. Cache MUST be disabled on certified paths (`A2-14`).
  if (req.checkerSpec.allowCache) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-cache-forbidden",
      message: "proof caching MUST be disabled on certified paths",
    };
  }

  // 2. Fragment admission (`FB2-03`, `A2-05`).
  let targetFragmentId: string;
  if (req.fragmentId !== undefined) {
    const spec = getCertifiedFragmentSpec(req.fragmentId);
    if (spec === null) {
      return {
        ok: false,
        status: "unsupported",
        code: "fragment-unknown-id",
        message: `unknown certified fragment '${req.fragmentId}'`,
      };
    }
    const expectedIsa =
      req.isaArch === "x86_64"
        ? "linux-x86_64"
        : req.isaArch === "aarch64"
          ? "linux-aarch64"
          : null;
    if (expectedIsa === null || spec.isa !== expectedIsa) {
      return {
        ok: false,
        status: "unsupported",
        code: "cert-fragment-arch-mismatch",
        message: `certified fragment '${spec.id}' (${spec.isa}) does not match isaArch '${req.isaArch}'`,
      };
    }
    targetFragmentId = spec.id;
  } else if (req.isaArch === "x86_64") {
    targetFragmentId = X64_SCALAR_LEAF_V1_ID;
  } else if (req.isaArch === "aarch64") {
    targetFragmentId = ARM64_SCALAR_LEAF_V1_ID;
  } else {
    return {
      ok: false,
      status: "unsupported",
      code: "cert-fragment-arch-unsupported",
      message: `no mechanized fragment classifier registered for '${req.isaArch}'`,
    };
  }
  const frag = classifyCertifiedFragment(targetFragmentId, req.bytes);
  if (!frag.admitted) {
    return {
      ok: false,
      status: "unsupported",
      code: frag.code,
      message: frag.reason,
    };
  }

  // 3. Formal ISA reference grade check (`FB2-14`).
  const isaEval = evaluateIsaReferenceCoverage(req.isaArch, req.usedExtensions);
  if (!isaEval.mechanized_certified_allowed) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-isa-reference-not-specification-grade",
      message: `ISA extensions [${isaEval.extensions.join(", ")}] are not eligible for mechanized_certified: ${isaEval.blocking_reasons.join("; ")}`,
      premises: isaEval.premises,
    };
  }

  // 4. Exact VC-set bijection check (zero dropped, extra, or duplicate VCs).
  if (req.expectedVcIds.length === 0) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-empty-vc-set",
      message: "certified verification requires at least one expected VC",
    };
  }
  const expectedSet = new Set<string>();
  for (let i = 0; i < req.expectedVcIds.length; i++) {
    const id = req.expectedVcIds[i]!.trim();
    if (id.length === 0 || expectedSet.has(id)) {
      return {
        ok: false,
        status: "rejected",
        code: "cert-invalid-expected-vc-set",
        message: `expectedVcIds contains empty or duplicate id '${req.expectedVcIds[i]!}'`,
      };
    }
    expectedSet.add(id);
  }
  const actualSet = new Set<string>();
  for (let i = 0; i < req.vcs.length; i++) {
    const item = req.vcs[i]!;
    const id = item.vcId.trim();
    if (id.length === 0 || actualSet.has(id)) {
      return {
        ok: false,
        status: "rejected",
        code: "cert-vc-set-mismatch",
        message: `vcs contains empty or duplicate vcId '${item.vcId}'`,
      };
    }
    if (!expectedSet.has(id)) {
      return {
        ok: false,
        status: "rejected",
        code: "cert-vc-set-mismatch",
        message: `unexpected vcId '${id}' not present in expectedVcIds`,
      };
    }
    actualSet.add(id);
  }
  if (actualSet.size !== expectedSet.size) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-vc-set-mismatch",
      message: `dropped VC detected: expected ${String(expectedSet.size)}, received ${String(actualSet.size)}`,
    };
  }

  // 5. Load & validate pinned HOL4/CakeML lockfile (`FB2-03`, `A2-12`).
  const lockRead = readLockfileRegularNoFollow(req.checkerSpec.lockfilePath);
  if (!lockRead.ok) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-unreadable",
      message: lockRead.message,
    };
  }
  if (lockRead.sha256 !== req.checkerSpec.expectedLockfileSha256) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-digest-mismatch",
      message: "lockfile SHA-256 does not match expectedLockfileSha256",
    };
  }
  const parsedLock = parseHolCheckerLockfile(lockRead.text);
  if (!parsedLock.ok) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-invalid",
      message: parsedLock.message,
    };
  }
  const lock = parsedLock.lock;
  if (lock.checker_id !== req.checkerSpec.checkerId) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-mismatch",
      message: `lockfile checker_id '${lock.checker_id}' does not match spec '${req.checkerSpec.checkerId}'`,
    };
  }
  if (lock.fragment_id !== frag.fragmentId) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-mismatch",
      message: `lockfile fragment_id '${lock.fragment_id}' does not match admitted '${frag.fragmentId}'`,
    };
  }
  if (lock.theory_digest !== frag.theoryDigest) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-theory-digest-mismatch",
      message: `lockfile theory_digest '${lock.theory_digest}' does not match fragment '${frag.theoryDigest}'`,
    };
  }
  if (lock.binary_sha256 !== req.checkerSpec.expectedBinarySha256) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-mismatch",
      message: "lockfile binary_sha256 does not match checkerSpec.expectedBinarySha256",
    };
  }
  if (lock.basis_ffi_sha256 !== req.checkerSpec.basisFfiSha256) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-lockfile-mismatch",
      message: "lockfile basis_ffi_sha256 does not match checkerSpec.basisFfiSha256",
    };
  }

  // Honesty gate: `unproved_native` can NEVER satisfy `requireMechanizedCertified: true`.
  const isMechanized =
    lock.checker_origin === "hol4_cakeml_compiled" &&
    (lock.backend === "cake_lpr" || lock.backend === "cake_lsr");
  if (req.requireMechanizedCertified && !isMechanized) {
    return {
      ok: false,
      status: "rejected",
      code: "cert-checker-not-mechanized",
      message: `checker '${lock.checker_id}' has origin '${lock.checker_origin}' (${lock.backend}); mechanized_certified requires a HOL4/CakeML compiled binary`,
    };
  }

  // 6. Per-VC admissibility, canonical DIMACS round-trip, LRAT check, and isolated external binary replay.
  const verifiedVcs: VerifiedVcRecord[] = [];
  const stageDir = mkdtempSync(join(tmpdir(), "zerolang-mech-cert-"));
  chmodSync(stageDir, 0o700);
  try {
    for (let i = 0; i < req.vcs.length; i++) {
      const vc = req.vcs[i]!;
      if (vc.cacheHit === true) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-cache-forbidden",
          message: `VC '${vc.vcId}' came from cache; certified paths forbid cached verdicts`,
        };
      }
      if (vc.smt2Text.trim().length === 0) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-vc-empty",
          message: `VC '${vc.vcId}' has empty SMT-LIB text`,
        };
      }
      if (smtUsesFloatingPoint(vc.smt2Text)) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-vc-fp-capped",
          message: `VC '${vc.vcId}' uses floating-point theory (capped at solver_crosschecked)`,
        };
      }
      const derivedFromSmt = deriveDimacsCnfFromSmt2(vc.smt2Text);
      if (!derivedFromSmt.ok) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-smt-cnf-binding-unproved",
          message: `VC '${vc.vcId}' SMT-to-CNF correspondence could not be verified: ${derivedFromSmt.message}`,
        };
      }
      const parsedCnf = parseDimacsCnf(vc.cnfText);
      if (!parsedCnf.ok) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-dimacs-invalid",
          message: `VC '${vc.vcId}' DIMACS failed strict parse (${parsedCnf.code}): ${parsedCnf.message}`,
        };
      }
      const canonicalCnfText = serializeDimacsCnf(parsedCnf.cnf);
      if (canonicalCnfText !== derivedFromSmt.canonicalCnfText) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-smt-cnf-mismatch",
          message: `VC '${vc.vcId}' supplied DIMACS CNF does not match the CNF derived from smt2Text`,
        };
      }
      const reparsed = parseDimacsCnf(canonicalCnfText);
      if (!reparsed.ok) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-dimacs-roundtrip-failed",
          message: `VC '${vc.vcId}' failed DIMACS canonical round-trip`,
        };
      }
      const actualCnfSha = computeDimacsCnfSha256(vc.cnfText);
      if (actualCnfSha !== vc.expectedCnfSha256) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-cnf-digest-mismatch",
          message: `VC '${vc.vcId}' CNF SHA-256 mismatch`,
        };
      }

      // Independent in-process LRAT RUP verification (defense-in-depth).
      const lratCheck = verifyLratProof(vc.cnfText, vc.lratText, vc.expectedCnfSha256);
      if (!lratCheck.ok) {
        return {
          ok: false,
          status: "rejected",
          code: "cert-lrat-failed",
          message: `VC '${vc.vcId}' LRAT verification failed (${lratCheck.code}): ${lratCheck.message}`,
        };
      }

      const cnfFile = join(stageDir, `vc-${String(i)}.cnf`);
      const lratFile = join(stageDir, `vc-${String(i)}.lrat`);
      writeReadOnlyFile(cnfFile, vc.cnfText);
      writeReadOnlyFile(lratFile, vc.lratText);

      const ext = runExternalProofChecker(req.checkerSpec, cnfFile, lratFile);
      if (!ext.ok) {
        return {
          ok: false,
          status: "rejected",
          code: ext.code,
          message: `VC '${vc.vcId}' external checker failed: ${ext.message}`,
        };
      }

      verifiedVcs.push({
        vcId: vc.vcId,
        vcSha256: sha256Text(vc.smt2Text),
        cnfSha256: ext.vcSha256,
        proofSha256: ext.proofSha256,
        lratStepsChecked: lratCheck.stepsChecked,
      });
    }
  } finally {
    try {
      rmSync(stageDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup error
    }
  }

  return {
    ok: true,
    assuranceLevel: isMechanized ? "mechanized_certified" : "kernel_checked",
    assuranceFact: isMechanized ? `mechanized_certified:${frag.fragmentId}` : "kernel_checked_native_lrat",
    fragmentId: frag.fragmentId,
    theoryDigest: frag.theoryDigest,
    checkerOrigin: lock.checker_origin,
    backend: lock.backend,
    binarySha256: lock.binary_sha256,
    lockfileSha256: lockRead.sha256,
    basisFfiSha256: lock.basis_ffi_sha256,
    verifiedVcs,
  };
}
