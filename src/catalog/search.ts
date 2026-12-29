/**
 * Local, manifest-computed discovery for the verified routine catalog.
 *
 * Scans `<catalogDir>/<domain>/<name>@<version>/` deterministically (zero network,
 * zero generated index checked into git), enforces target and ISA profile compatibility
 * via `profileAdmits`, scores lexical + Rosetta-alias matches, and abstains cleanly
 * (`matches: []`) when no routine satisfies the query and compatibility filters.
 */
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { basename, dirname, join, resolve, sep } from "node:path";

import { archById } from "../arch/descriptor.ts";
import { profileAdmits } from "../verify/isa-policy.ts";
import { isWasmTarget } from "../wasm/targets.ts";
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
import {
  catalogRoot,
  checkTrustedPosixCatalogTree,
  checkTrustedPosixEntry,
} from "./place.ts";
import { isAreaArchDirName, resolveV3BundleContext } from "./layout.ts";
import { MANIFEST_SCHEMA_V2, manifestCodeHexRelPath } from "./schema.ts";
import {
  readBundleSealedFile,
  readContainedRegularFile,
  resolveSealedRoutinePaths,
  resolveSealedWasmRoutinePaths,
  validateBundleDir,
} from "./validate.ts";
import { verifyCatalogBundleWithSource } from "./verify.ts";
import { findSealedWasmCodeHex, wasmAnatomyArchDir } from "./wasm-contract.ts";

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
  area: string;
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
 * Curated Rosetta aliases from C/Rust/Go/POSIX names to canonical zerolang catalog families.
 * Each key is a normalized alias token; values are canonical base routine IDs (`domain/name`).
 * Architecture-suffixed (`domain-arm64/name`, `domain-wasm/name`), legacy `wasm/` names, and
 * SIMD counterparts (`*_sse2` -> `*_neon` / `*_simd128`) are expanded dynamically at lookup time.
 */
const ROSETTA_ALIASES: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  ["from_utf8", ["utf8/validate"]],
  ["fromutf8", ["utf8/validate"]],
  ["validutf8", ["utf8/validate"]],
  ["runecount", ["utf8/count_codepoints"]],
  ["runecountinstring", ["utf8/count_codepoints"]],
  ["decoderune", ["utf8/decode_one"]],
  ["encoderune", ["utf8/encode_one"]],
  ["is_char_boundary", ["utf8/is_boundary"]],
  ["strchr", ["core/find_byte", "core/memchr"]],
  ["memchr", ["core/memchr", "core/memchr_sse2", "core/find_byte"]],
  ["indexbyte", ["core/find_byte", "core/memchr", "core/memchr_sse2"]],
  ["strlen", ["core/strlen"]],
  ["strnlen", ["core/strnlen", "core/strnlen_sse2", "core/strlen"]],
  ["memcpy", ["core/memcpy"]],
  ["memmove", ["core/memmove"]],
  ["memset", ["core/memset"]],
  ["memcmp", ["core/memcmp", "core/memcmp_sse2"]],
  ["memeq", ["core/span_eq", "core/memeq_sse2"]],
  ["count_byte", ["core/count_byte_sse2"]],
  ["atoi", ["core/parse_u64_dec", "core/parse_i64_dec"]],
  ["strtoull", ["core/parse_u64_dec"]],
  ["parseuint", ["core/parse_u64_dec"]],
  ["formatuint", ["core/fmt_u64_dec"]],
  ["itoa", ["core/fmt_i64_dec", "core/fmt_u64_dec"]],
  ["fnv1a", ["core/fnv1a_64"]],
  ["crc32", ["core/crc32"]],
  ["adler32", ["core/adler32"]],
  ["getopt", ["cli/opt_classify", "cli/opt_short_has", "cli/opt_split_eq"]],
  ["getenv", ["cli/env_split_eq"]],
  ["errno", ["cli/exit_status_from_err"]],
  ["strip", ["str/ascii_trim_left", "str/ascii_trim_right"]],
  ["ident", ["str/ascii_is_ident"]],
  ["dotdot", ["path/has_dotdot"]],
  ["json", ["json/skip_ws", "json/classify_token", "json/is_literal", "json/string_end", "json/number_end"]],
  ["json_ws", ["json/skip_ws"]],
  ["jsonws", ["json/skip_ws"]],
  ["json_token", ["json/classify_token"]],
  ["jsontoken", ["json/classify_token"]],
  ["json_literal", ["json/is_literal"]],
  ["jsonliteral", ["json/is_literal"]],
  ["json_string", ["json/string_end"]],
  ["jsonstring", ["json/string_end"]],
  ["json_number", ["json/number_end"]],
  ["jsonnumber", ["json/number_end"]],
  ["base64", ["codec/b64_is_valid"]],
  ["csv", ["codec/csv_next_field_len"]],
  ["urlencode", ["codec/url_percent_valid"]],
  ["basename", ["path/basename_off"]],
  ["dirname", ["path/dirname_len"]],
  ["extname", ["path/ext_off"]],
  ["trim", ["str/ascii_trim_left", "str/ascii_trim_right"]],
  ["bsearch", ["sort/bsearch_u8"]],
  ["is_sorted", ["sort/is_sorted_u8"]],
  ["popcount", ["buf/bitset_popcount"]],
  ["ffs", ["buf/bitset_first_set"]],
  ["memrchr", ["mem/memrchr"]],
  ["be64", ["mem/be64_load"]],
  ["explicit_bzero", ["mem/memzero_explicit", "crypto/ct_memzero"]],
  ["constanttimecompare", ["crypto/ct_memeq"]],
  ["constant_time_compare", ["crypto/ct_memeq"]],
  ["chacha20", ["crypto/chacha20_qr"]],
  ["http", ["http/req_line_method", "http/eoh_scan", "http/chunk_size_parse"]],
  ["http_eoh", ["http/eoh_scan"]],
  ["eoh", ["http/eoh_scan"]],
  ["http_method", ["http/req_line_method"]],
  ["chunked", ["http/chunk_size_parse"]],
  ["chunk_size", ["http/chunk_size_parse"]],
  ["ipv4", ["net/ipv4_parse"]],
  ["parse_ipv4", ["net/ipv4_parse"]],
  ["inet_aton", ["net/ipv4_parse"]],
  ["rfc3339", ["time/rfc3339_date_valid"]],
  ["iso8601", ["time/rfc3339_date_valid"]],
  ["leap_year", ["time/is_leap_year"]],
  ["leapyear", ["time/is_leap_year"]],
  ["hex", ["codec/hex_is_valid"]],
  ["saturating_add", ["math/sat_add_u64"]],
  ["sat_add", ["math/sat_add_u64"]],
  ["saturating_sub", ["math/sat_sub_u64"]],
  ["sat_sub", ["math/sat_sub_u64"]],
  ["rotate_left", ["math/rotl_u64"]],
  ["rotl", ["math/rotl_u64"]],
  ["rotate_right", ["math/rotr_u64"]],
  ["rotr", ["math/rotr_u64"]],
  ["leading_zeros", ["math/clz_u64"]],
  ["clz", ["math/clz_u64"]],
  ["trailing_zeros", ["math/ctz_u64"]],
  ["ctz", ["math/ctz_u64"]],
  ["isqrt", ["math/isqrt_u32"]],
  ["expf", ["math/exp_f32"]],
  ["logf", ["math/log_f32"]],
  ["smoothstep", ["math/smoothstep_f32"]],
  ["noise2d", ["shade/noise_grad_2d"]],
  ["perlin2d", ["shade/noise_grad_2d"]],
  ["fbm", ["shade/fbm_ridged_2d"]],
  ["ridged", ["shade/fbm_ridged_2d"]],
  ["atmosphere", ["shade/sky_atmosphere"]],
  ["aerial_perspective", ["shade/sky_atmosphere"]],
  ["heightfield", ["geom/ray_heightfield"]],
  ["png_stream", ["img/write_png_stream"]],
  ["zlib", ["compress/zlib_hdr_valid", "core/adler32"]],
  ["gzip", ["compress/gzip_hdr_len", "core/crc32"]],
  ["deflate", ["compress/deflate_stored_encode", "compress/deflate_stored_decode", "compress/deflate_stored_hdr_check"]],
  ["inflate", ["compress/deflate_stored_decode"]],
  ["lz77", ["compress/lz77_match_len"]],
  ["compress", ["compress/deflate_stored_encode", "compress/deflate_stored_decode", "compress/lz77_match_len"]],
]);

/**
 * Expands a canonical `domain/name` Rosetta alias ID into its architecture-suffixed
 * (`domain-arm64/name`, `domain-wasm/name`), legacy `wasm/` (`wasm/name`, `wasm/domain_name`,
 * `wasm/domain_name64`), and SIMD (`*_sse2` -> `*_neon`, `*_simd128`) counterparts.
 */
function addExpandedArchAliases(id: string, out: Set<string>): void {
  out.add(id);
  const slash = id.indexOf("/");
  if (slash <= 0) return;
  const domain = id.slice(0, slash);
  const name = id.slice(slash + 1);
  if (domain === "wasm" || domain.indexOf("-") >= 0) return;
  out.add(`${domain}-arm64/${name}`);
  out.add(`${domain}-wasm/${name}`);
  out.add(`wasm/${name}`);
  out.add(`wasm/${domain}_${name}`);
  out.add(`wasm/${domain}_${name}64`);
  if (name.endsWith("_sse2")) {
    const stem = name.slice(0, name.length - 5);
    out.add(`${domain}-arm64/${stem}_neon`);
    out.add(`${domain}-wasm/${stem}_simd128`);
  }
}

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
  area: string,
  relBundleDir: string,
  bdir: string,
  validateSeals: boolean = true,
): BundleLoadOutcome {
  if (validateSeals) {
    const validated = validateBundleDir(bdir);
    if (validated.ok === false) {
      return { ok: false, code: validated.code, message: validated.message };
    }
  }
  const v3Ctx = resolveV3BundleContext(bdir);
  let rootReal: string;
  try {
    rootReal = realpathSync(v3Ctx !== null ? v3Ctx.bundleRoot : bdir);
  } catch (err) {
    return { ok: false, code: "contract-violation", message: (err as Error).message };
  }

  let id = "";
  let version = "";
  let target = "";
  let profile = "";
  let codeBytes = 0;
  let codeSha256 = "";
  let codeRel: string | null = null;
  let summary = "";
  let cObj: JsonObject | null = null;

  if (v3Ctx !== null) {
    const mLoaded = readContainedRegularFile(rootReal, v3Ctx.manifestPath);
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
    const archesObj = asObj(objGet(mObj, "arches"));
    const archEntry = archesObj !== null ? asObj(objGet(archesObj, v3Ctx.archKey)) : null;
    if (archEntry === null) {
      return { ok: false, code: "contract-violation", message: `bundle ${relBundleDir} missing arches.${v3Ctx.archKey}` };
    }
    cObj = asObj(objGet(archEntry, "contract"));
    if (cObj === null) {
      return { ok: false, code: "contract-violation", message: `bundle ${relBundleDir} missing contract` };
    }
    id = asString(objGet(archEntry, "id")) ?? "";
    version = asString(objGet(mObj, "version")) ?? "";
    target = asString(objGet(cObj, "target")) ?? "";
    profile = asString(objGet(cObj, "isa_profile")) ?? "";
    codeBytes = asSafeInt(objGet(cObj, "code_bytes")) ?? 0;
    codeSha256 = asString(objGet(cObj, "code_sha256")) ?? "";
    if (id.length === 0 || version.length === 0 || target.length === 0 || profile.length === 0) {
      return { ok: false, code: "contract-violation", message: `bundle ${relBundleDir} is missing required metadata` };
    }
    const filesObj = asObj(objGet(archEntry, "files"));
    const sealedPaths: string[] = filesObj !== null ? filesObj.keys : [];
    const expectedCode = `${v3Ctx.archKey}/code.hex`;
    if (sealedPaths.indexOf(expectedCode) < 0) {
      return {
        ok: false,
        code: "contract-violation",
        message: `bundle ${relBundleDir} does not seal ${expectedCode}`,
      };
    }
    codeRel = "code.hex";
    const intentRel =
      sealedPaths.indexOf(`${v3Ctx.archKey}/intent.md`) >= 0
        ? `${v3Ctx.archKey}/intent.md`
        : sealedPaths.indexOf("intent.md") >= 0
          ? "intent.md"
          : null;
    if (intentRel !== null) {
      const intentLoaded = readContainedRegularFile(rootReal, join(v3Ctx.bundleRoot, intentRel));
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
  } else {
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
      return { ok: false, code: "contract-violation", message: `bundle ${relBundleDir} seals no routine contract` };
    }

    const cLoaded = readContainedRegularFile(rootReal, join(bdir, contractRel));
    if (cLoaded.ok === false) {
      return { ok: false, code: "contract-violation", message: cLoaded.message };
    }
    const cParsed = parseJson(cLoaded.data.toString("utf8"));
    if (!cParsed.ok) {
      return { ok: false, code: "contract-violation", message: cParsed.message };
    }
    cObj = asObj(cParsed.value);
    if (cObj === null) {
      return { ok: false, code: "contract-violation", message: `${contractRel} must be an object` };
    }

    id = asString(objGet(mObj, "id")) ?? "";
    version = asString(objGet(mObj, "version")) ?? "";
    target = asString(objGet(cObj, "target")) ?? "";
    profile = asString(objGet(cObj, "isa_profile")) ?? "";
    codeBytes = asSafeInt(objGet(cObj, "code_bytes")) ?? 0;
    codeSha256 = asString(objGet(cObj, "code_sha256")) ?? "";
    if (id.length === 0 || version.length === 0 || target.length === 0 || profile.length === 0) {
      return { ok: false, code: "contract-violation", message: `bundle ${relBundleDir} is missing required metadata` };
    }

    const arch = archById(target);
    if (arch !== null) {
      codeRel = manifestCodeHexRelPath(sealedPaths, arch);
    } else if (isWasmTarget(target)) {
      codeRel = findSealedWasmCodeHex(sealedPaths, wasmAnatomyArchDir(target));
    }
    if (codeRel === null) {
      return {
        ok: false,
        code: "contract-violation",
        message: `bundle ${relBundleDir} does not seal one routine source for target ${target}`,
      };
    }

    if (sealedPaths.indexOf("intent.md") >= 0) {
      const intentLoaded = readBundleSealedFile(bdir, rootReal, "intent.md");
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
  const idDomain = slashIdx >= 0 ? id.slice(0, slashIdx) : area;
  const shortName = slashIdx >= 0 ? id.slice(slashIdx + 1) : id;

  const idTokenSet = new Set<string>(tokenize(id + " " + idDomain + " " + area + " " + shortName));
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
      area,
      domain: idDomain,
      name: shortName,
      target,
      profile,
      codeBytes,
      codeSha256,
      sourceHexRel: `${relBundleDir}/${codeRel}`,
      bundleDir: relBundleDir,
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

function tryLoadCatalogBundleEntry(
  area: string,
  relBundleDir: string,
  bdir: string,
  validateSeals: boolean,
  out: IndexedBundle[],
): void {
  const v3Ctx = resolveV3BundleContext(bdir);
  const manifestPath = v3Ctx !== null ? v3Ctx.manifestPath : join(bdir, "manifest.json");
  let hasManifest = false;
  try {
    const mst = lstatSync(manifestPath);
    hasManifest = mst.isFile() && !mst.isSymbolicLink();
    if (mst.isSymbolicLink()) {
      process.stderr.write(
        `warning: skipping untrusted catalog bundle "${bdir}" (${manifestPath} is a symbolic link)\n`,
      );
      return;
    }
  } catch {
    hasManifest = false;
  }
  if (!hasManifest) return;
  const treeTrust = checkTrustedPosixCatalogTree(bdir);
  if (treeTrust.ok === false) {
    process.stderr.write(
      `warning: skipping untrusted catalog bundle "${bdir}" (${treeTrust.path} ${treeTrust.reason})\n`,
    );
    return;
  }
  const loaded = loadValidatedBundle(area, relBundleDir, bdir, validateSeals);
  if (!loaded.ok) return;
  out.push(loaded.bundle);
}

function scanCatalogBundles(catalogDir: string, validateSeals: boolean = true): IndexedBundle[] {
  const out: IndexedBundle[] = [];
  if (!existsSync(catalogDir)) return out;
  let areas: string[];
  try {
    areas = readdirSync(catalogDir).sort();
  } catch {
    return out;
  }

  for (let di = 0; di < areas.length; di++) {
    const area = areas[di] as string;
    const areaPath = join(catalogDir, area);
    let lst: ReturnType<typeof lstatSync>;
    try {
      lst = lstatSync(areaPath);
    } catch {
      continue;
    }
    if (!lst.isDirectory() && !lst.isSymbolicLink()) continue;
    const domTrust = checkTrustedPosixEntry(areaPath, "dir");
    if (domTrust.ok === false) {
      process.stderr.write(
        `warning: skipping untrusted catalog directory "${areaPath}" (${domTrust.path} ${domTrust.reason})\n`,
      );
      continue;
    }

    let childNames: string[];
    try {
      childNames = readdirSync(areaPath).sort();
    } catch {
      continue;
    }

    for (let bi = 0; bi < childNames.length; bi++) {
      const child = childNames[bi] as string;
      if (child.startsWith(".") || child.indexOf("@") <= 0) continue;
      const childPath = join(areaPath, child);
      let childLst: ReturnType<typeof lstatSync>;
      try {
        childLst = lstatSync(childPath);
      } catch {
        continue;
      }
      if (!childLst.isDirectory() && !childLst.isSymbolicLink()) continue;

      // Legacy flat bundle directly at catalog/<domain>/<name>@<ver>/manifest.json
      // vs unified v3 bundle at catalog/<area>/<name>@<ver>/manifest.json + <arch>/
      let hasDirectManifest = false;
      try {
        lstatSync(join(childPath, "manifest.json"));
        hasDirectManifest = true;
      } catch {
        hasDirectManifest = false;
      }
      if (hasDirectManifest) {
        const bundleTrust = checkTrustedPosixEntry(childPath, "dir");
        if (bundleTrust.ok === false) {
          process.stderr.write(
            `warning: skipping untrusted catalog directory "${childPath}" (${bundleTrust.path} ${bundleTrust.reason})\n`,
          );
          continue;
        }
        let isV3 = false;
        let v3Arches: string[] = [];
        try {
          const rReal = realpathSync(childPath);
          const mLoaded = readContainedRegularFile(rReal, join(childPath, "manifest.json"));
          if (mLoaded.ok) {
            const mp = parseJson(mLoaded.data.toString("utf8"));
            const mo = mp.ok ? asObj(mp.value) : null;
            if (mo !== null && asString(objGet(mo, "schema")) === "zerolang-manifest-v3") {
              isV3 = true;
              const aObj = asObj(objGet(mo, "arches"));
              if (aObj !== null) v3Arches = aObj.keys.slice().sort();
            }
          }
        } catch {
          isV3 = false;
        }
        if (isV3) {
          for (let ni = 0; ni < v3Arches.length; ni++) {
            const sub = v3Arches[ni] as string;
            if (!isAreaArchDirName(sub)) continue;
            const bdir = join(childPath, sub);
            tryLoadCatalogBundleEntry(area, `${area}/${child}/${sub}`, bdir, validateSeals, out);
          }
          continue;
        }
        tryLoadCatalogBundleEntry(area, `${area}/${child}`, childPath, validateSeals, out);
        continue;
      }

      // Nested bundle-arch layout: catalog/<area>/<name>@<ver>/<arch>/manifest.json
      const bundleTrust = checkTrustedPosixEntry(childPath, "dir");
      if (bundleTrust.ok === false) {
        process.stderr.write(
          `warning: skipping untrusted catalog directory "${childPath}" (${bundleTrust.path} ${bundleTrust.reason})\n`,
        );
        continue;
      }
      let subNames: string[];
      try {
        subNames = readdirSync(childPath).sort();
      } catch {
        continue;
      }
      for (let ni = 0; ni < subNames.length; ni++) {
        const sub = subNames[ni] as string;
        if (!isAreaArchDirName(sub)) continue;
        const bdir = join(childPath, sub);
        tryLoadCatalogBundleEntry(area, `${area}/${child}/${sub}`, bdir, validateSeals, out);
      }
    }
  }
  return out;
}

const QUERY_TO_ID_ABBREV: ReadonlyMap<string, string> = new Map<string, string>([
  ["option", "opt"],
  ["options", "opt"],
  ["equals", "eq"],
  ["equal", "eq"],
  ["decimal", "dec"],
  ["environment", "env"],
  ["compare", "cmp"],
  ["header", "hdr"],
]);

function exactMatchTier(bundle: IndexedBundle, qNorm: string): number {
  if (qNorm.length === 0) return 0;
  if (qNorm === bundle.id.toLowerCase()) return 2;
  if (qNorm === bundle.name.toLowerCase()) return 1;
  return 0;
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

  if (exactMatchTier(bundle, qNorm) > 0) {
    return 100;
  }

  let score = 0;
  const isAliasMatch = aliasHits.has(bundle.id);
  if (isAliasMatch) {
    score += 60;
  }

  let idSpecificMatched = 0;
  let docSpecificMatched = 0;

  for (let i = 0; i < specificTokens.length; i++) {
    const tok = specificTokens[i] as string;
    const freq = df.get(tok) ?? 0;
    const idf = Math.log((corpusSize + 1) / (freq + 1)) + 1;
    const exactId = bundle.idTokens.has(tok);
    const abbrevTok = QUERY_TO_ID_ABBREV.get(tok) ?? null;
    const abbrevId = !exactId && abbrevTok !== null && bundle.idTokens.has(abbrevTok);
    const exactDoc = bundle.docTokens.has(tok);
    let prefixIdTok: string | null = null;
    let prefixDocTok: string | null = null;

    if (!exactId && !abbrevId && tok.length >= 4) {
      for (const dt of bundle.idTokens) {
        if (dt.length >= 4 && (dt.startsWith(tok) || tok.startsWith(dt))) {
          prefixIdTok = dt;
          break;
        }
      }
    }
    if (!exactId && !abbrevId && !exactDoc && prefixIdTok === null && tok.length >= 4) {
      for (const dt of bundle.docTokens) {
        if (dt.length >= 4 && (dt.startsWith(tok) || tok.startsWith(dt))) {
          prefixDocTok = dt;
          break;
        }
      }
    }

    if (exactId) {
      idSpecificMatched += 1;
      docSpecificMatched += 1;
      score += 6 * idf;
    } else if (abbrevId && abbrevTok !== null) {
      idSpecificMatched += 1;
      docSpecificMatched += 1;
      const abbrevFreq = Math.max(freq, df.get(abbrevTok) ?? 0);
      const abbrevIdf = Math.log((corpusSize + 1) / (abbrevFreq + 1)) + 1;
      score += 4.5 * abbrevIdf;
    } else if (prefixIdTok !== null) {
      idSpecificMatched += 1;
      docSpecificMatched += 1;
      const prefixFreq = Math.max(freq, df.get(prefixIdTok) ?? 0);
      const prefixIdf = Math.log((corpusSize + 1) / (prefixFreq + 1)) + 1;
      score += 3 * prefixIdf;
    } else if (exactDoc) {
      docSpecificMatched += 1;
      score += 3 * idf;
    } else if (prefixDocTok !== null) {
      docSpecificMatched += 1;
      const prefixFreq = Math.max(freq, df.get(prefixDocTok) ?? 0);
      const prefixIdf = Math.log((corpusSize + 1) / (prefixFreq + 1)) + 1;
      score += 1.5 * prefixIdf;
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
    if (domainFilter !== null && b.domain !== domainFilter && b.area !== domainFilter) continue;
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
        for (let j = 0; j < ids.length; j++) addExpandedArchAliases(ids[j] as string, aliasHits);
      }
    }
  }

  type ScoredCandidate = { match: CatalogSearchMatch; bundleDir: string; rankTier: number };
  const qNorm = queryRaw.trim().toLowerCase();
  const scored: ScoredCandidate[] = [];
  for (let i = 0; i < eligible.length; i++) {
    const b = eligible[i] as IndexedBundle;
    const score = scoreBundle(b, queryRaw, specificTokens, allTokens, aliasHits, df, Math.max(1, all.length));
    if (score <= 0) continue;
    scored.push({
      bundleDir: b.bundleDir,
      rankTier: exactMatchTier(b, qNorm),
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
    if (b.rankTier !== a.rankTier) return b.rankTier - a.rankTier;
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

/**
 * The one routine source the verifier checks for this bundle, with the bytes it verified.
 *
 * The wasm resolver refuses a bundle that seals more than one `src/<arch>/*.hex`, and the
 * native resolver does the same for `src/<arch>/*.hex`, so a copy is never taken from a
 * file other than the one `verifyCatalogBundle` approved.
 */
function verifiedRoutineSource(bdir: string): { ok: true; relPath: string; text: string } | { ok: false; code: string; message: string } {
  const wasm = resolveSealedWasmRoutinePaths(bdir);
  if (wasm.ok) return { ok: true, relPath: wasm.codeHexRelPath, text: wasm.codeHexData.toString("utf8") };
  if (wasm.notWasm === false) return { ok: false, code: wasm.code, message: wasm.message };
  const native = resolveSealedRoutinePaths(bdir);
  if (native.ok) return { ok: true, relPath: native.codeHexRelPath, text: native.codeHexData.toString("utf8") };
  return { ok: false, code: native.code, message: native.message };
}

const COPY_WRITE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;

function isRefusedCopyTarget(fullPath: string): boolean {
  try {
    const st = lstatSync(fullPath);
    return st.isSymbolicLink() || !st.isFile();
  } catch {
    return false;
  }
}

/**
 * Writes `text` to `dest` so that no other process can redirect the write.
 *
 * The bytes go to a freshly created (`O_CREAT|O_EXCL|O_NOFOLLOW`) file in the destination
 * directory, whose descriptor is checked to be a regular file, and only then is it renamed
 * over `dest`. No `lstat` guards a write in place: the commit is a rename, which never
 * follows a link, so a symlink planted at `dest` is replaced rather than written through,
 * and an existing symlink, directory, or other non-file is refused outright.
 */
function writeCopyAtomically(dest: string, text: string): { ok: true } | { ok: false; code: string; message: string } {
  if (isRefusedCopyTarget(dest)) {
    return { ok: false, code: "usage", message: `--out refuses symlink or non-file target: ${dest}` };
  }
  const parent = dirname(dest);
  const tmpPath = join(parent, ".zero-show-" + String(process.pid) + "-" + randomBytes(6).toString("hex") + ".tmp");
  let fd = -1;
  try {
    fd = openSync(tmpPath, COPY_WRITE_FLAGS, 0o644);
    const opened = fstatSync(fd);
    if (opened.isFile() === false) {
      return { ok: false, code: "usage", message: `--out refuses non-file target: ${dest}` };
    }
    const buf: Buffer = Buffer.from(text, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      const n = writeSync(fd, buf, offset, buf.length - offset);
      if (n <= 0) return { ok: false, code: "write-failed", message: "short write to " + tmpPath };
      offset += n;
    }
    closeSync(fd);
    fd = -1;
    if (O_NOFOLLOW_FLAG === 0 && isRefusedCopyTarget(dest)) {
      return { ok: false, code: "usage", message: `--out refuses symlink or non-file target: ${dest}` };
    }
    renameSync(tmpPath, dest);
    return { ok: true };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { ok: false, code: "write-failed", message: "cannot write " + dest + ": " + detail };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // The descriptor is already unusable; the refusal below is the report.
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // The rename consumed the temporary file, or it was never created.
    }
  }
}

/** True when `candidate` is `root` or sits inside it, comparing resolved paths. */
function isSameOrInside(candidate: string, root: string): boolean {
  if (candidate === root) return true;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return candidate.startsWith(prefix);
}

/** A catalog path segment: one plain name, never `.`, `..`, or anything holding a separator. */
function isCatalogSegment(text: string): boolean {
  if (text.length === 0 || text === "." || text === "..") return false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] as string;
    const ok =
      (ch >= "a" && ch <= "z") ||
      (ch >= "A" && ch <= "Z") ||
      (ch >= "0" && ch <= "9") ||
      ch === "_" ||
      ch === "-" ||
      ch === ".";
    if (!ok) return false;
  }
  return true;
}

/**
 * `--id` is a catalog identifier, not a path: it must be exactly `<domain>/<name>` where both
 * segments are plain names, so a supplied `..` or separator can never walk out of the catalog.
 */
function isCatalogIdShape(text: string): boolean {
  const slashIdx = text.indexOf("/");
  if (slashIdx <= 0 || slashIdx !== text.lastIndexOf("/")) return false;
  return isCatalogSegment(text.slice(0, slashIdx)) && isCatalogSegment(text.slice(slashIdx + 1));
}

function isCatalogVersionShape(text: string): boolean {
  return isCatalogSegment(text);
}

export type CopyVerifiedBundleResult =
  | { ok: true; relPath: string; text: string }
  | { ok: false; code: string; message: string };

/**
 * Verifies a catalog bundle and copies the exact in-memory source buffer that passed
 * verification to `outPath` without ever re-reading the bundle source file from disk.
 *
 * `afterVerify` is an optional hook used by tests to swap the on-disk bundle source
 * between verification and writing and prove the writer still emits only verified bytes.
 */
export function copyVerifiedBundleSource(
  bdir: string,
  outPath: string,
  afterVerify?: () => void,
): CopyVerifiedBundleResult {
  const verified = verifyCatalogBundleWithSource(bdir, false);
  if (verified.report.ok === false || verified.source === null) {
    return { ok: false, code: verified.report.code, message: verified.report.message };
  }
  if (afterVerify !== undefined) {
    afterVerify();
  }
  const dest = resolve(outPath);
  let bundleReal: string;
  try {
    bundleReal = realpathSync(bdir);
  } catch (err) {
    return { ok: false, code: "contract-violation", message: (err as Error).message };
  }
  let destReal: string | null = null;
  try {
    destReal = realpathSync(dest);
  } catch {
    // If `dest` does not exist yet, resolve its parent directory so a symlinked parent
    // pointing inside `bundleReal` cannot bypass the self-overwrite refusal.
    try {
      destReal = join(realpathSync(dirname(dest)), basename(dest));
    } catch {
      destReal = null;
    }
  }
  if (destReal !== null ? isSameOrInside(destReal, bundleReal) : isSameOrInside(dest, resolve(bdir))) {
    return {
      ok: false,
      code: "usage",
      message: `--out refuses to overwrite the catalog bundle it copies from: ${dest}`,
    };
  }
  const written = writeCopyAtomically(dest, verified.source.text);
  if (written.ok === false) {
    return { ok: false, code: written.code, message: written.message };
  }
  return { ok: true, relPath: verified.source.relPath, text: verified.source.text };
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
  if (!isCatalogIdShape(wantId) || (wantVersion !== null && !isCatalogVersionShape(wantVersion))) {
    return { ok: false, code: "usage", message: `catalog show needs --id <domain/name[@version]>: ${trimmed}` };
  }
  const targetFilter = options?.target !== undefined && options?.target !== null && options.target.length > 0 ? options.target : null;

  const all = scanCatalogBundles(dir, false);
  const candidateIds: string[] = [wantId];
  if (targetFilter !== null) {
    const slash = wantId.indexOf("/");
    if (slash > 0) {
      const dom = wantId.slice(0, slash);
      const name = wantId.slice(slash + 1);
      if (targetFilter === "linux-aarch64" && !dom.endsWith("-arm64")) {
        candidateIds.push(`${dom}-arm64/${name}`);
      } else if (targetFilter.startsWith("wasm") && !dom.endsWith("-wasm") && dom !== "wasm") {
        candidateIds.push(`${dom}-wasm/${name}`);
        candidateIds.push(`wasm/${name}`);
        candidateIds.push(`wasm/${dom}_${name}`);
      }
    }
  }
  let found: IndexedBundle | null = null;
  let firstInvalid: { code: string; message: string } | null = null;
  for (let ci = 0; ci < candidateIds.length && found === null; ci++) {
    const matchId = candidateIds[ci] as string;
    for (let i = 0; i < all.length; i++) {
      const b = all[i] as IndexedBundle;
      if (b.id !== matchId) continue;
      if (wantVersion !== null && b.version !== wantVersion) continue;
      if (targetFilter !== null && b.target !== targetFilter) continue;
      const recheck = validateBundleDir(join(dir, b.bundleDir));
      if (recheck.ok === false) {
        if (wantVersion !== null) {
          return { ok: false, code: recheck.code, message: recheck.message };
        }
        if (firstInvalid === null) {
          firstInvalid = { code: recheck.code, message: recheck.message };
        }
        continue;
      }
      found = b;
      break;
    }
  }

  if (found === null) {
    if (firstInvalid !== null) {
      return { ok: false, code: firstInvalid.code, message: firstInvalid.message };
    }
    // If a matching bundle directory exists on disk but failed seal validation, report the
    // validation refusal code rather than a generic not-found.
    const slashIdx = wantId.indexOf("/");
    if (slashIdx > 0) {
      const domain = wantId.slice(0, slashIdx);
      const name = wantId.slice(slashIdx + 1);
      const area =
        domain.endsWith("-arm64") && domain.length > 6
          ? domain.slice(0, domain.length - 6)
          : domain.endsWith("-wasm") && domain.length > 5
            ? domain.slice(0, domain.length - 5)
            : domain;
      const preferredArches: readonly string[] =
        domain.endsWith("-arm64") && domain.length > 6
          ? ["arm64"]
          : domain.endsWith("-wasm") && domain.length > 5
            ? ["wasm32", "wasm64"]
            : domain === "wasm"
              ? ["wasm32", "wasm64"]
              : ["x86_64", "arm64", "wasm32", "wasm64"];

      const probeAreas: { readonly areaName: string; readonly arches: readonly string[] | null }[] = [
        { areaName: area, arches: preferredArches },
      ];
      if (domain !== area) {
        probeAreas.push({ areaName: domain, arches: null });
      } else {
        probeAreas.push({ areaName: area, arches: null });
      }

      for (let pi = 0; pi < probeAreas.length; pi++) {
        const probe = probeAreas[pi]!;
        const areaDir = join(dir, probe.areaName);
        if (!existsSync(areaDir)) continue;
        const areaTrust = checkTrustedPosixEntry(areaDir, "dir");
        if (areaTrust.ok === false) {
          const msg = `untrusted catalog directory "${areaDir}" (${areaTrust.path} ${areaTrust.reason})`;
          process.stderr.write(`warning: refusing ${msg}\n`);
          return { ok: false, code: "untrusted-catalog-entry", message: msg };
        }
        try {
          const entries = readdirSync(areaDir).sort();
          for (let i = 0; i < entries.length; i++) {
            const bname = entries[i] as string;
            const matchesName =
              wantVersion !== null ? bname === `${name}@${wantVersion}` : bname.startsWith(`${name}@`);
            if (!matchesName) continue;
            const containerDir = join(areaDir, bname);
            if (probe.arches !== null) {
              const containerTrust = checkTrustedPosixEntry(containerDir, "dir");
              if (containerTrust.ok === false) {
                const msg = `untrusted catalog directory "${containerDir}" (${containerTrust.path} ${containerTrust.reason})`;
                process.stderr.write(`warning: refusing ${msg}\n`);
                return { ok: false, code: "untrusted-catalog-entry", message: msg };
              }
              for (let ai = 0; ai < probe.arches.length; ai++) {
                const arch = probe.arches[ai]!;
                const bdir = join(containerDir, arch);
                if (!existsSync(join(bdir, "manifest.json")) && resolveV3BundleContext(bdir) === null) continue;
                const treeTrust = checkTrustedPosixCatalogTree(bdir);
                if (treeTrust.ok === false) {
                  const msg = `untrusted catalog bundle "${bdir}" (${treeTrust.path} ${treeTrust.reason})`;
                  process.stderr.write(`warning: refusing ${msg}\n`);
                  return { ok: false, code: "untrusted-catalog-entry", message: msg };
                }
                const checked = loadValidatedBundle(probe.areaName, `${probe.areaName}/${bname}/${arch}`, bdir);
                if (!checked.ok) {
                  return { ok: false, code: checked.code, message: checked.message };
                }
              }
            } else {
              if (!existsSync(join(containerDir, "manifest.json"))) continue;
              // Skip unified v3 bundle roots (their per-arch dirs were probed above).
              try {
                const cReal = realpathSync(containerDir);
                const mRaw = readContainedRegularFile(cReal, join(containerDir, "manifest.json"));
                if (mRaw.ok) {
                  const mp = parseJson(mRaw.data.toString("utf8"));
                  const mo = mp.ok ? asObj(mp.value) : null;
                  if (mo !== null && asString(objGet(mo, "schema")) === "zerolang-manifest-v3") continue;
                }
              } catch {
                // fall through to trust check below
              }
              const treeTrust = checkTrustedPosixCatalogTree(containerDir);
              if (treeTrust.ok === false) {
                const msg = `untrusted catalog bundle "${containerDir}" (${treeTrust.path} ${treeTrust.reason})`;
                process.stderr.write(`warning: refusing ${msg}\n`);
                return { ok: false, code: "untrusted-catalog-entry", message: msg };
              }
              const checked = loadValidatedBundle(probe.areaName, `${probe.areaName}/${bname}`, containerDir);
              if (!checked.ok) {
                return { ok: false, code: checked.code, message: checked.message };
              }
            }
          }
        } catch {
          // Fall through to next probe or not-found below.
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
  if (wantOut) {
    const bdir = join(dir, found.bundleDir);
    const copied = copyVerifiedBundleSource(bdir, options!.outPath as string);
    if (copied.ok === false) {
      return { ok: false, code: copied.code, message: copied.message };
    }
    out.source_hex = `${found.bundleDir}/${copied.relPath}`;
    if (options?.includeHex === true) {
      out.hex = copied.text;
    }
    out.wrote = options!.outPath as string;
  } else if (options?.includeHex === true) {
    const bdir = join(dir, found.bundleDir);
    const recheck = validateBundleDir(bdir);
    if (recheck.ok === false) {
      return { ok: false, code: recheck.code, message: recheck.message };
    }
    const source = verifiedRoutineSource(bdir);
    if (source.ok === false) {
      return { ok: false, code: source.code, message: source.message };
    }
    out.source_hex = `${found.bundleDir}/${source.relPath}`;
    out.hex = source.text;
  }
  return out;
}
