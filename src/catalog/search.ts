/**
 * Local, manifest-computed discovery for the verified routine catalog.
 *
 * Scans `<catalogDir>/<domain>/<name>@<version>/` deterministically (zero network,
 * zero generated index checked into git), enforces target and ISA profile compatibility
 * via `profileAdmits`, scores lexical + Rosetta-alias matches, and abstains cleanly
 * (`matches: []`) when no routine satisfies the query and compatibility filters.
 */
import { existsSync, lstatSync, readdirSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import { profileAdmits } from "../verify/isa-policy.ts";
import {
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonObject,
  type JsonValue,
} from "./json.ts";
import { catalogRoot } from "./place.ts";
import { MANIFEST_SCHEMA_V2, manifestCodeHexRelPath } from "./schema.ts";
import { readContainedRegularFile, validateBundleDir } from "./validate.ts";
import { verifyCatalogBundle } from "./verify.ts";

export type CatalogSearchMatch = {
  id: string;
  version: string;
  target: string;
  profile: string;
  code_bytes: number;
  source_hex: string;
  summary: string;
  score: number;
};

export type CatalogSearchReport = {
  ok: true;
  total_scanned: number;
  matched: number;
  matches: CatalogSearchMatch[];
};

export type CatalogShowParamSummary = {
  reg: string;
  name: string;
  kind: string;
};

export type CatalogShowReport =
  | {
      ok: true;
      id: string;
      version: string;
      target: string;
      profile: string;
      code_bytes: number;
      code_sha256: string;
      source_hex: string;
      bundle_dir: string;
      summary: string;
      side_effect_class: string;
      params: CatalogShowParamSummary[];
      returns: CatalogShowParamSummary[];
      clobbers: string[];
      preserves: string[];
      stack_bytes: number;
      stack_align: number;
      hex?: string;
      wrote?: string;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

export type CatalogSearchOptions = {
  catalogDir?: string | null;
  target?: string | null;
  profile?: string | null;
  domain?: string | null;
  query?: string | null;
  limit?: number;
};

type IndexedBundle = {
  id: string;
  version: string;
  domain: string;
  name: string;
  target: string;
  profile: string;
  codeBytes: number;
  codeSha256: string;
  sourceHexRel: string;
  bundleDir: string;
  summary: string;
  sideEffectClass: string;
  params: CatalogShowParamSummary[];
  returns: CatalogShowParamSummary[];
  clobbers: string[];
  preserves: string[];
  stackBytes: number;
  stackAlign: number;
  idTokens: ReadonlySet<string>;
  docTokens: ReadonlySet<string>;
};

const STOPWORDS: ReadonlySet<string> = new Set<string>([
  "a", "an", "and", "or", "the", "in", "of", "to", "for", "with", "from", "on", "at", "by", "as", "is",
  "std", "core", "unicode", "single", "one", "all", "any", "into", "over", "using",
  "buffer", "buf", "input", "output", "return", "returns", "check", "compute", "calculate", "get",
  "bit", "bits", "64", "32", "16", "8", "unsigned", "signed", "byte", "bytes", "len", "length",
  "span", "slice", "ptr", "pointer", "int", "integer", "val", "value", "values", "sign",
  "x86", "x64", "amd64", "arm64", "aarch64", "linux", "wasm", "wasm32", "wasm64",
  "sse", "sse2", "sse4", "avx", "avx2", "avx512", "neon", "simd", "leaf", "func", "scalar",
]);

/**
 * Curated Rosetta aliases from C/Rust/Go/POSIX names to zerolang catalog families.
 * Each key is a normalized alias token; values are canonical routine IDs.
 */
const ROSETTA_ALIASES: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  ["from_utf8", ["utf8/validate"]],
  ["fromutf8", ["utf8/validate"]],
  ["validutf8", ["utf8/validate"]],
  ["runecount", ["utf8/count_codepoints"]],
  ["runecountinstring", ["utf8/count_codepoints"]],
  ["decoderune", ["utf8/decode_one"]],
  ["strchr", ["core/find_byte", "core/memchr"]],
  ["memchr", ["core/memchr", "core/find_byte"]],
  ["indexbyte", ["core/find_byte", "core/memchr"]],
  ["strlen", ["core/strlen"]],
  ["strnlen", ["core/strnlen", "core/strlen"]],
  ["memcpy", ["core/memcpy"]],
  ["memmove", ["core/memmove"]],
  ["memset", ["core/memset"]],
  ["memcmp", ["core/memcmp"]],
  ["atoi", ["core/parse_u64_dec", "core/parse_i64_dec"]],
  ["strtoull", ["core/parse_u64_dec"]],
  ["parseuint", ["core/parse_u64_dec"]],
  ["formatuint", ["core/fmt_u64_dec"]],
  ["itoa", ["core/fmt_i64_dec", "core/fmt_u64_dec"]],
  ["fnv1a", ["core/fnv1a_64"]],
  ["crc32", ["core/crc32"]],
  ["adler32", ["core/adler32"]],
  ["getopt", ["cli/opt_classify", "cli/opt_short_has", "cli/opt_split_eq"]],
]);

/** Splits camelCase, snake_case, `::`, `/`, `-`, and punctuation into lowercase tokens. */
function tokenize(text: string): string[] {
  const expanded = text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/=/g, " equals ")
    .toLowerCase();
  const raw = expanded.split(/[^a-z0-9]+/);
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const t = raw[i] as string;
    if (t.length > 0) out.push(t);
  }
  return out;
}

/** Normalized compact keys (preserving `from_utf8` and `runecount` forms) for Rosetta lookup. */
function aliasKeys(query: string): string[] {
  const keys: string[] = [];
  const parts = query.toLowerCase().split(/[^a-z0-9_]+/);
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i] as string;
    if (p.length === 0) continue;
    keys.push(p);
    const flat = p.replace(/_/g, "");
    if (flat !== p && flat.length > 0) keys.push(flat);
  }
  return keys;
}

function resolveCatalogDir(explicit: string | null | undefined): string {
  if (explicit !== null && explicit !== undefined && explicit.length > 0) {
    return resolve(explicit);
  }
  return catalogRoot();
}

function isProfileCompatible(callerProfile: string, calleeProfile: string): boolean {
  if (callerProfile === calleeProfile) return true;
  return profileAdmits(callerProfile, calleeProfile);
}

function readJsonStringArray(val: JsonValue | null): string[] {
  const items = asArr(val);
  if (items === null) return [];
  const out: string[] = [];
  for (let i = 0; i < items.length; i++) {
    const s = asString(items[i] as JsonValue);
    if (s !== null) out.push(s);
  }
  return out;
}

function readParamSummaries(val: JsonValue | null): CatalogShowParamSummary[] {
  const items = asArr(val);
  if (items === null) return [];
  const out: CatalogShowParamSummary[] = [];
  for (let i = 0; i < items.length; i++) {
    const obj = asObj(items[i] as JsonValue);
    if (obj === null) continue;
    const reg = asString(objGet(obj, "reg")) ?? String(asSafeInt(objGet(obj, "index")) ?? i);
    const name = asString(objGet(obj, "name")) ?? "";
    const kind = asString(objGet(obj, "kind")) ?? asString(objGet(obj, "type")) ?? "";
    out.push({ reg, name, kind });
  }
  return out;
}

function resolveSealedContractRelPath(mObj: JsonObject, sealedPaths: readonly string[]): string | null {
  if (sealedPaths.indexOf("contract.json") >= 0) {
    return "contract.json";
  }
  const schema = asString(objGet(mObj, "schema")) ?? "";
  const kind = asString(objGet(mObj, "kind")) ?? "routine";
  if (schema === MANIFEST_SCHEMA_V2 && kind === "routine") {
    const nested: string[] = [];
    for (let i = 0; i < sealedPaths.length; i++) {
      const p = sealedPaths[i] as string;
      if (p.startsWith("contracts/") && p.endsWith(".json")) {
        nested.push(p);
      }
    }
    if (nested.length === 1) {
      return nested[0] as string;
    }
  }
  return null;
}

type BundleLoadOutcome =
  | { ok: true; bundle: IndexedBundle; rootReal: string; codeRel: string }
  | { ok: false; code: string; message: string };

function loadValidatedBundle(
  domain: string,
  bname: string,
  bdir: string,
  validateSeals: boolean = true,
): BundleLoadOutcome {
  if (validateSeals) {
    const validated = validateBundleDir(bdir);
    if (validated.ok === false) {
      return { ok: false, code: validated.code, message: validated.message };
    }
  }
  let rootReal: string;
  try {
    rootReal = realpathSync(bdir);
  } catch (err) {
    return { ok: false, code: "contract-violation", message: (err as Error).message };
  }

  const mLoaded = readContainedRegularFile(rootReal, join(bdir, "manifest.json"));
  if (mLoaded.ok === false) {
    return { ok: false, code: "contract-violation", message: mLoaded.message };
  }
  const mParsed = parseJson(mLoaded.data.toString("utf8"));
  if (!mParsed.ok) {
    return { ok: false, code: "contract-violation", message: mParsed.message };
  }
  const mObj: JsonObject | null = asObj(mParsed.value);
  if (mObj === null) {
    return { ok: false, code: "contract-violation", message: "manifest.json must be an object" };
  }

  const filesObj = asObj(objGet(mObj, "files"));
  const sealedPaths: string[] = filesObj !== null ? filesObj.keys : [];
  const contractRel = resolveSealedContractRelPath(mObj, sealedPaths);
  if (contractRel === null) {
    return { ok: false, code: "contract-violation", message: `bundle ${domain}/${bname} seals no routine contract` };
  }

  const cLoaded = readContainedRegularFile(rootReal, join(bdir, contractRel));
  if (cLoaded.ok === false) {
    return { ok: false, code: "contract-violation", message: cLoaded.message };
  }
  const cParsed = parseJson(cLoaded.data.toString("utf8"));
  if (!cParsed.ok) {
    return { ok: false, code: "contract-violation", message: cParsed.message };
  }
  const cObj: JsonObject | null = asObj(cParsed.value);
  if (cObj === null) {
    return { ok: false, code: "contract-violation", message: `${contractRel} must be an object` };
  }

  const id = asString(objGet(mObj, "id")) ?? "";
  const version = asString(objGet(mObj, "version")) ?? "";
  const target = asString(objGet(cObj, "target")) ?? "";
  const profile = asString(objGet(cObj, "isa_profile")) ?? "";
  const codeBytes = asSafeInt(objGet(cObj, "code_bytes")) ?? 0;
  const codeSha256 = asString(objGet(cObj, "code_sha256")) ?? "";
  if (id.length === 0 || version.length === 0 || target.length === 0 || profile.length === 0) {
    return { ok: false, code: "contract-violation", message: `bundle ${domain}/${bname} is missing required metadata` };
  }

  const arch = archById(target);
  let codeRel: string | null = null;
  if (arch !== null) {
    codeRel = manifestCodeHexRelPath(sealedPaths, arch);
    if (codeRel === null && sealedPaths.indexOf(arch.codeHexFile) >= 0) {
      codeRel = arch.codeHexFile;
    }
  } else {
    for (let si = 0; si < sealedPaths.length; si++) {
      const sp = sealedPaths[si] as string;
      if (sp.endsWith(".hex") || sp.endsWith(".wasm")) {
        codeRel = sp;
        break;
      }
    }
  }
  if (codeRel === null) {
    const fallback = manifestCodeHexRelPath(sealedPaths, DEFAULT_ARCH);
    if (fallback !== null) codeRel = fallback;
  }
  if (codeRel === null) {
    return { ok: false, code: "contract-violation", message: `bundle ${domain}/${bname} seals no routine source` };
  }

  let summary = "";
  if (sealedPaths.indexOf("intent.md") >= 0) {
    const intentLoaded = readContainedRegularFile(rootReal, join(bdir, "intent.md"));
    if (intentLoaded.ok) {
      const lines = intentLoaded.data.toString("utf8").split("\n");
      for (let li = 0; li < lines.length; li++) {
        const trimmed = (lines[li] as string).trim();
        if (trimmed.length > 0 && !trimmed.startsWith("#")) {
          summary = trimmed.slice(0, 140);
          break;
        }
      }
    }
  }

  const abiObj = asObj(objGet(cObj, "abi"));
  const memObj = asObj(objGet(cObj, "memory"));
  const params = abiObj !== null ? readParamSummaries(objGet(abiObj, "params")) : [];
  const returns =
    abiObj !== null
      ? readParamSummaries(objGet(abiObj, "returns") ?? objGet(abiObj, "results"))
      : [];
  const clobbers = abiObj !== null ? readJsonStringArray(objGet(abiObj, "clobbers")) : [];
  const preserves = abiObj !== null ? readJsonStringArray(objGet(abiObj, "preserves")) : [];
  const stackBytes = abiObj !== null ? (asSafeInt(objGet(abiObj, "stack_bytes")) ?? 0) : 0;
  const stackAlign = abiObj !== null ? (asSafeInt(objGet(abiObj, "stack_align")) ?? 8) : 8;
  const sideEffectClass = memObj !== null ? (asString(objGet(memObj, "side_effect_class")) ?? "pure") : "pure";

  const slashIdx = id.indexOf("/");
  const shortName = slashIdx >= 0 ? id.slice(slashIdx + 1) : id;

  const idTokenSet = new Set<string>(tokenize(id + " " + domain + " " + shortName));
  const paramNames: string[] = [];
  for (let pi = 0; pi < params.length; pi++) {
    const pname = (params[pi] as CatalogShowParamSummary).name;
    if (pname.length > 0) paramNames.push(pname);
  }
  const docTokenSet = new Set<string>(tokenize(id + " " + summary + " " + paramNames.join(" ")));

  return {
    ok: true,
    rootReal,
    codeRel,
    bundle: {
      id,
      version,
      domain,
      name: shortName,
      target,
      profile,
      codeBytes,
      codeSha256,
      sourceHexRel: `${domain}/${bname}/${codeRel}`,
      bundleDir: `${domain}/${bname}`,
      summary,
      sideEffectClass,
      params,
      returns,
      clobbers,
      preserves,
      stackBytes,
      stackAlign,
      idTokens: idTokenSet,
      docTokens: docTokenSet,
    },
  };
}

function scanCatalogBundles(catalogDir: string, validateSeals: boolean = true): IndexedBundle[] {
  const out: IndexedBundle[] = [];
  if (!existsSync(catalogDir)) return out;
  let domains: string[];
  try {
    domains = readdirSync(catalogDir).sort();
  } catch {
    return out;
  }

  for (let di = 0; di < domains.length; di++) {
    const domain = domains[di] as string;
    const domainPath = join(catalogDir, domain);
    let isDir = false;
    try {
      isDir = statSync(domainPath).isDirectory();
    } catch {
      isDir = false;
    }
    if (!isDir) continue;

    let bundleNames: string[];
    try {
      bundleNames = readdirSync(domainPath).sort();
    } catch {
      continue;
    }

    for (let bi = 0; bi < bundleNames.length; bi++) {
      const bname = bundleNames[bi] as string;
      const bdir = join(domainPath, bname);
      if (!existsSync(join(bdir, "manifest.json"))) continue;
      const loaded = loadValidatedBundle(domain, bname, bdir, validateSeals);
      if (!loaded.ok) continue;
      out.push(loaded.bundle);
    }
  }
  return out;
}

function scoreBundle(
  bundle: IndexedBundle,
  queryRaw: string,
  specificTokens: readonly string[],
  allTokens: readonly string[],
  aliasHits: ReadonlySet<string>,
  df: ReadonlyMap<string, number>,
  corpusSize: number,
): number {
  const qNorm = queryRaw.trim().toLowerCase();
  if (qNorm.length === 0) return 1;

  if (qNorm === bundle.id.toLowerCase() || qNorm === bundle.name.toLowerCase()) {
    return 100;
  }

  let score = 0;
  const isAliasMatch = aliasHits.has(bundle.id);
  if (isAliasMatch) {
    score += 40;
  }

  let idSpecificMatched = 0;
  let docSpecificMatched = 0;

  for (let i = 0; i < specificTokens.length; i++) {
    const tok = specificTokens[i] as string;
    const freq = df.get(tok) ?? 0;
    const idf = Math.log((corpusSize + 1) / (freq + 1)) + 1;
    let matchedId = bundle.idTokens.has(tok);
    let matchedDoc = bundle.docTokens.has(tok);

    if (!matchedId && tok.length >= 4) {
      for (const dt of bundle.idTokens) {
        if (dt.length >= 4 && (dt.startsWith(tok) || tok.startsWith(dt))) {
          matchedId = true;
          break;
        }
      }
    }
    if (!matchedDoc && tok.length >= 4) {
      for (const dt of bundle.docTokens) {
        if (dt.length >= 4 && (dt.startsWith(tok) || tok.startsWith(dt))) {
          matchedDoc = true;
          break;
        }
      }
    }

    if (matchedId) {
      idSpecificMatched += 1;
      docSpecificMatched += 1;
      score += 6 * idf;
    } else if (matchedDoc) {
      docSpecificMatched += 1;
      score += 3 * idf;
    }
  }

  if (!isAliasMatch) {
    if (specificTokens.length === 0) {
      let hits = 0;
      for (let i = 0; i < allTokens.length; i++) {
        if (bundle.idTokens.has(allTokens[i] as string)) hits += 1;
      }
      if (hits < Math.max(1, Math.ceil(allTokens.length * 0.5))) return 0;
      score += hits * 3;
    } else {
      const coverage = docSpecificMatched / specificTokens.length;
      if (docSpecificMatched === 0) return 0;
      if (specificTokens.length === 1) {
        if (idSpecificMatched === 0 && score < 5) return 0;
      } else {
        const strongMulti = docSpecificMatched >= 2 && idSpecificMatched >= 1;
        if (coverage < 0.5 && !strongMulti) return 0;
        if (docSpecificMatched === 1 && idSpecificMatched === 0) return 0;
      }
    }
  }

  for (let i = 0; i < allTokens.length; i++) {
    const tok = allTokens[i] as string;
    if (bundle.idTokens.has(tok)) score += 0.5;
    else if (bundle.docTokens.has(tok)) score += 0.25;
  }

  return Math.round(score * 100) / 100;
}

export function searchCatalog(options: CatalogSearchOptions): CatalogSearchReport {
  const dir = resolveCatalogDir(options.catalogDir);
  // Scan metadata first (using readContainedRegularFile) so target/profile/query filters eliminate
  // non-matching bundles before hashing, then strictly validate every matching candidate's seals
  // via `validateBundleDir` before returning it.
  const all = scanCatalogBundles(dir, false);
  const targetFilter = options.target !== undefined && options.target !== null && options.target.length > 0 ? options.target : null;
  const profileFilter = options.profile !== undefined && options.profile !== null && options.profile.length > 0 ? options.profile : null;
  const domainFilter = options.domain !== undefined && options.domain !== null && options.domain.length > 0 ? options.domain : null;
  const queryRaw = options.query !== undefined && options.query !== null ? options.query.trim() : "";
  const limitRaw = options.limit !== undefined && Number.isFinite(options.limit) ? Math.floor(options.limit) : 5;
  const limit = Math.max(1, Math.min(20, limitRaw));

  const eligible: IndexedBundle[] = [];
  for (let i = 0; i < all.length; i++) {
    const b = all[i] as IndexedBundle;
    if (targetFilter !== null && b.target !== targetFilter) continue;
    if (domainFilter !== null && b.domain !== domainFilter) continue;
    if (profileFilter !== null && !isProfileCompatible(profileFilter, b.profile)) continue;
    eligible.push(b);
  }

  const df = new Map<string, number>();
  for (let i = 0; i < all.length; i++) {
    const b = all[i] as IndexedBundle;
    for (const tok of b.docTokens) {
      df.set(tok, (df.get(tok) ?? 0) + 1);
    }
  }

  const allTokens = tokenize(queryRaw);
  const specificSet = new Set<string>();
  for (let i = 0; i < allTokens.length; i++) {
    const t = allTokens[i] as string;
    if (!STOPWORDS.has(t)) specificSet.add(t);
  }
  const specificTokens = Array.from(specificSet);

  const aliasHits = new Set<string>();
  if (queryRaw.length > 0) {
    const aKeys = aliasKeys(queryRaw);
    for (let i = 0; i < aKeys.length; i++) {
      const ids = ROSETTA_ALIASES.get(aKeys[i] as string);
      if (ids !== undefined) {
        for (let j = 0; j < ids.length; j++) aliasHits.add(ids[j] as string);
      }
    }
  }

  type ScoredCandidate = { match: CatalogSearchMatch; bundleDir: string };
  const scored: ScoredCandidate[] = [];
  for (let i = 0; i < eligible.length; i++) {
    const b = eligible[i] as IndexedBundle;
    const score = scoreBundle(b, queryRaw, specificTokens, allTokens, aliasHits, df, Math.max(1, all.length));
    if (score <= 0) continue;
    scored.push({
      bundleDir: b.bundleDir,
      match: {
        id: b.id,
        version: b.version,
        target: b.target,
        profile: b.profile,
        code_bytes: b.codeBytes,
        source_hex: b.sourceHexRel,
        summary: b.summary,
        score,
      },
    });
  }

  scored.sort((a, b) => {
    if (b.match.score !== a.match.score) return b.match.score - a.match.score;
    if (a.match.code_bytes !== b.match.code_bytes) return a.match.code_bytes - b.match.code_bytes;
    return a.match.id < b.match.id ? -1 : a.match.id > b.match.id ? 1 : 0;
  });

  // Fail closed: validate bundle seals on every candidate match before surfacing it.
  const verifiedMatches: CatalogSearchMatch[] = [];
  for (let i = 0; i < scored.length; i++) {
    const item = scored[i] as ScoredCandidate;
    const checked = validateBundleDir(join(dir, item.bundleDir));
    if (!checked.ok) continue;
    verifiedMatches.push(item.match);
  }

  return {
    ok: true,
    total_scanned: all.length,
    matched: verifiedMatches.length,
    matches: verifiedMatches.slice(0, limit),
  };
}

export function showCatalogRoutine(
  idOrRef: string,
  options?: { catalogDir?: string | null; target?: string | null; includeHex?: boolean; outPath?: string | null },
): CatalogShowReport {
  const dir = resolveCatalogDir(options?.catalogDir);
  const trimmed = idOrRef.trim();
  if (trimmed.length === 0) {
    return { ok: false, code: "usage", message: "catalog show needs --id <domain/name[@version]>" };
  }
  const atIdx = trimmed.indexOf("@");
  const wantId = atIdx >= 0 ? trimmed.slice(0, atIdx) : trimmed;
  const wantVersion = atIdx >= 0 ? trimmed.slice(atIdx + 1) : null;
  const targetFilter = options?.target !== undefined && options?.target !== null && options.target.length > 0 ? options.target : null;

  const all = scanCatalogBundles(dir, false);
  let found: IndexedBundle | null = null;
  for (let i = 0; i < all.length; i++) {
    const b = all[i] as IndexedBundle;
    if (b.id !== wantId) continue;
    if (wantVersion !== null && b.version !== wantVersion) continue;
    if (targetFilter !== null && b.target !== targetFilter) continue;
    const recheck = validateBundleDir(join(dir, b.bundleDir));
    if (recheck.ok === false) {
      return { ok: false, code: recheck.code, message: recheck.message };
    }
    found = b;
    break;
  }

  if (found === null) {
    // If a matching bundle directory exists on disk but failed seal validation, report the
    // validation refusal code rather than a generic not-found.
    const slashIdx = wantId.indexOf("/");
    if (slashIdx > 0) {
      const domain = wantId.slice(0, slashIdx);
      const name = wantId.slice(slashIdx + 1);
      const domainDir = join(dir, domain);
      if (existsSync(domainDir)) {
        try {
          const entries = readdirSync(domainDir).sort();
          for (let i = 0; i < entries.length; i++) {
            const bname = entries[i] as string;
            const matchesName =
              wantVersion !== null ? bname === `${name}@${wantVersion}` : bname.startsWith(`${name}@`);
            if (!matchesName) continue;
            const bdir = join(domainDir, bname);
            if (!existsSync(join(bdir, "manifest.json"))) continue;
            const checked = loadValidatedBundle(domain, bname, bdir);
            if (!checked.ok) {
              return { ok: false, code: checked.code, message: checked.message };
            }
          }
        } catch {
          // Fall through to not-found below.
        }
      }
    }
    return {
      ok: false,
      code: "not-found",
      message: `catalog routine not found: ${trimmed}${targetFilter !== null ? ` (target ${targetFilter})` : ""}`,
    };
  }

  const out: CatalogShowReport = {
    ok: true,
    id: found.id,
    version: found.version,
    target: found.target,
    profile: found.profile,
    code_bytes: found.codeBytes,
    code_sha256: found.codeSha256,
    source_hex: found.sourceHexRel,
    bundle_dir: found.bundleDir,
    summary: found.summary,
    side_effect_class: found.sideEffectClass,
    params: found.params,
    returns: found.returns,
    clobbers: found.clobbers,
    preserves: found.preserves,
    stack_bytes: found.stackBytes,
    stack_align: found.stackAlign,
  };
  const wantOut = options?.outPath !== undefined && options?.outPath !== null && options.outPath.trim().length > 0;
  if (options?.includeHex === true || wantOut) {
    const bdir = join(dir, found.bundleDir);
    const recheck = validateBundleDir(bdir);
    if (recheck.ok === false) {
      return { ok: false, code: recheck.code, message: recheck.message };
    }
    if (wantOut) {
      const verified = verifyCatalogBundle(bdir, false);
      if (verified.ok === false) {
        return { ok: false, code: verified.code, message: verified.message };
      }
    }
    let rootReal: string;
    try {
      rootReal = realpathSync(bdir);
    } catch (err) {
      return { ok: false, code: "contract-violation", message: (err as Error).message };
    }
    const loadedHex = readContainedRegularFile(rootReal, join(dir, found.sourceHexRel));
    if (loadedHex.ok === false) {
      return { ok: false, code: "contract-violation", message: loadedHex.message };
    }
    const hexText = loadedHex.data.toString("utf8");
    if (options?.includeHex === true) {
      out.hex = hexText;
    }
    if (wantOut) {
      const dest = resolve(options!.outPath as string);
      try {
        const st = lstatSync(dest);
        if (st.isSymbolicLink() || st.isDirectory()) {
          return { ok: false, code: "usage", message: `--out refuses symlink or directory target: ${dest}` };
        }
      } catch {
        // Destination does not exist yet; safe to create.
      }
      writeFileSync(dest, hexText, "utf8");
      out.wrote = options!.outPath as string;
    }
  }
  return out;
}
