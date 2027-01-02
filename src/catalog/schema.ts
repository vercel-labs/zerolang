/**
 * Normative schemas and fail-closed validators for zerolang catalog bundles:
 *   - `contract.json` (`zerolang-contract-v1`): machine-checked ABI, memory, stack,
 *     side-effect, and termination summary for a byte-native catalog routine.
 *   - `manifest.json` (`zerolang-manifest-v1`): content-addressed SHA-256 seal of
 *     every file in a catalog bundle.
 *
 * Operates strictly on closed `JsonValue` trees from `parseJson`, so every validator
 * compiles statically under `scriptc --strict` with zero dynamic-tier fallbacks.
 */
import {
  DEFAULT_ARCH,
  DEFAULT_ARCH_ID,
  X86_64_ARCH,
  archById,
  type ArchDescriptor,
  type ArchId,
} from "../arch/descriptor.ts";
import {
  parseProfileSpec,
  profileAllowsKmask,
  profileAllowsVector,
  profileTracksVectorPartition,
} from "../verify/isa-policy.ts";
import {
  LIBRARY_STATUS_MAX,
  LIBRARY_STATUS_MIN,
  LINUX_ERRNO_MAX,
  LINUX_ERRNO_MIN,
  STATUS_ABI_MODES,
  STEP_API_SHAPES,
  STEP_STATE_MAX_BYTES,
  STEP_STATE_MAX_VERSION,
  STEP_STATE_MIN_BYTES,
  type StatusAbiMode,
  type StepApiShape,
} from "./abi-status.ts";
import {
  asArr,
  asBool,
  asObj,
  asSafeInt,
  asString,
  objGet,
  type JsonObject,
  type JsonValue,
} from "./json.ts";

export const CONTRACT_SCHEMA = "zerolang-contract-v1";
export const CONTRACT_SCHEMA_V2 = "zerolang-contract-v2";
export type ContractSchema = "zerolang-contract-v1" | "zerolang-contract-v2";
export const MANIFEST_SCHEMA = "zerolang-manifest-v1";
export const MANIFEST_SCHEMA_V2 = "zerolang-manifest-v2";
export const MANIFEST_SCHEMA_V3 = "zerolang-manifest-v3";
export type ManifestSchema = "zerolang-manifest-v1" | "zerolang-manifest-v2" | "zerolang-manifest-v3";
export type CatalogItemKind = "routine" | "set" | "data" | "program";
export const CATALOG_ITEM_KINDS: readonly CatalogItemKind[] = [
  "routine",
  "set",
  "data",
  "program",
];
export const SUPPORTED_TARGET: ArchId = DEFAULT_ARCH_ID;
export const MAX_CONTRACT_STACK_BYTES = 4096;
export const MAX_SPAN_DEPTH = 8;

export type RegionId = "buf" | "rodata" | "scratch" | "arena" | "framebuf" | "stack";

export const REGION_IDS: readonly RegionId[] = [
  "buf",
  "rodata",
  "scratch",
  "arena",
  "framebuf",
  "stack",
];

export type SideEffectClass =
  | "pure"
  | "mem_write"
  | "stateful_arena"
  | "syscall:read"
  | "syscall:write"
  | "syscall:exit"
  | "syscall:mmap_rw"
  | "syscall:mprotect"
  | "syscall:seccomp"
  | "syscall:futex"
  | "syscall:clone";

export const SIDE_EFFECT_CLASSES: readonly SideEffectClass[] = [
  "pure",
  "mem_write",
  "stateful_arena",
  "syscall:read",
  "syscall:write",
  "syscall:exit",
  "syscall:mmap_rw",
  "syscall:mprotect",
  "syscall:seccomp",
  "syscall:futex",
  "syscall:clone",
];

export type VerificationMode = "self_verified" | "audited_syscall_primitive";

export type TerminationKind =
  | "straight_line"
  | "bounded_loop"
  | "nested_bounded_loop"
  | "bounded_recursion"
  | "os_blocking";

export const TERMINATION_KINDS: readonly TerminationKind[] = [
  "straight_line",
  "bounded_loop",
  "nested_bounded_loop",
  "bounded_recursion",
  "os_blocking",
];

export const MAX_RECURSION_DEPTH = 64;

export type RecursionMeasureExpr = {
  op: "sub";
  hi_reg: string;
  lo_reg: string;
};

export type RecursionSpec = {
  /** Strictly decreasing non-negative integer parameter register (e.g. "rdi" or "x0"). Mutually exclusive with `measure_expr`. */
  measure_reg?: string;
  /** Strictly decreasing non-negative interval measure `hi_reg - lo_reg` (e.g. binary search / partition `[lo, hi)`). Mutually exclusive with `measure_reg`. */
  measure_expr?: RecursionMeasureExpr;
  /** Static upper bound on recursion depth (nested calls), in [1, 64]. */
  max_depth: number;
  /** Optional upper bound on this routine's single-activation stack frame bytes (enables tight asymmetric SCC stack budgeting). */
  frame_bytes?: number;
};

export const MAX_SPAN_ALIGN_UP = 65536;
export const MAX_SPAN_SHIFT = 52;
export const MAX_RODATA_PC_REL_OFFSET = 0x7fff0000;

export type SpanExpr =
  | { op: "const"; value: number }
  | { op: "param"; reg: string }
  | { op: "add"; a: SpanExpr; b: SpanExpr }
  | { op: "sub"; a: SpanExpr; b: SpanExpr }
  | { op: "mul"; a: SpanExpr; b: SpanExpr }
  | { op: "div_const"; a: SpanExpr; divisor: number }
  | { op: "shr_const"; a: SpanExpr; shift: number }
  | { op: "min"; a: SpanExpr; b: SpanExpr }
  | { op: "max"; a: SpanExpr; b: SpanExpr }
  | { op: "align_up"; a: SpanExpr; align: number };

/**
 * An upper bound on a declared integer parameter or return.
 *
 * The literal and `profile.*` bounds are all inside the verifier's tracked interval
 * domain. `profile.max_u64` is the full unsigned 64-bit range: wider than anything the
 * tracked domain can represent, so the caller model holds the value unknown instead of
 * narrowing it. It is only valid on a 64-bit unsigned declaration.
 */
export type IntLimit =
  | number
  | "profile.max_input_bytes"
  | "profile.max_copy_bytes"
  | "profile.max_tracked"
  | "profile.max_u64";

export type IntParam = {
  reg: string;
  name: string;
  kind: "int";
  width: 8 | 16 | 32 | 64;
  signed: boolean;
  min: number;
  max: IntLimit;
};

export type PtrParam = {
  reg: string;
  name: string;
  kind: "ptr";
  access: "read" | "write" | "readwrite";
  regions: RegionId[];
  span_bytes: SpanExpr;
  align: 1 | 2 | 4 | 8 | 16 | 32 | 64;
  nullable: boolean;
  exact_rodata_digest?: string;
  /** When true, the callee is proved neither to store this pointer into non-stack memory nor to return it. */
  no_capture?: boolean;
};

export type StructPtrParam = {
  reg: string;
  name: string;
  kind: "struct_ptr";
  struct_type: string;
  access: "read" | "write" | "readwrite";
  regions: RegionId[];
  span_bytes: SpanExpr;
  align: 1 | 2 | 4 | 8 | 16 | 32 | 64;
  nullable: boolean;
  /** When true, the callee is proved neither to store this pointer into non-stack memory nor to return it. */
  no_capture?: boolean;
};

/**
 * Struct descriptor types whose fields carry embedded runtime pointers modeled specially by
 * `verifyContractBytes` (currently only `arena_v1`). Every other `struct_ptr` parameter is
 * verified as a flat, pure-scalar byte span bounded strictly by `span_bytes` and `regions`.
 */
export const POINTER_BEARING_STRUCT_TYPES: ReadonlySet<string> = new Set([
  "arena_v1",
]);

/**
 * True iff a `struct_ptr` parameter denotes a pure-scalar struct with no embedded runtime
 * pointer semantics (i.e. not in `POINTER_BEARING_STRUCT_TYPES`).
 */
export function isPureScalarStructParam(param: StructPtrParam): boolean {
  return !POINTER_BEARING_STRUCT_TYPES.has(param.struct_type);
}

export type FloatParam = {
  reg: string;
  name: string;
  kind: "f32" | "f64" | "vec4f";
  finite_only?: boolean;
};

export type ContractParam = IntParam | PtrParam | StructPtrParam | FloatParam;

export type IntReturn = {
  reg: string;
  name: string;
  kind: "int";
  width: 8 | 16 | 32 | 64;
  signed: boolean;
  min: number;
  max: IntLimit;
  max_param?: string;
};

export type PtrReturn = {
  reg: string;
  name: string;
  kind: "ptr";
  region: RegionId;
  span_bytes: SpanExpr;
  nullable: boolean;
};

export type PtrAliasReturn = {
  reg: string;
  name: string;
  kind: "ptr_alias";
  same_as_param: string;
};

export type FloatReturn = {
  reg: string;
  name: string;
  kind: "f32" | "f64" | "vec4f";
  finite_only?: boolean;
};

export type ContractReturn = IntReturn | PtrReturn | PtrAliasReturn | FloatReturn;

export type RodataSpec = {
  sha256: string;
  bytes: number;
  align: 1 | 2 | 4 | 8 | 16 | 32 | 64;
  /** Optional signed fixed byte offset (`rodata_va - code_va`) for sealed PC-relative rodata and jump tables. */
  pc_rel_offset?: number;
};

export type StepContract = {
  api_shape: StepApiShape;
  state_reg: string;
  state_bytes: number;
  state_align: 8 | 16;
  state_version: number;
};

export type RoutineContract = {
  schema: ContractSchema;
  id: string;
  version: string;
  target: ArchId;
  isa_profile: string;
  verification_mode: VerificationMode;
  code_sha256: string;
  code_bytes: number;
  rodata: RodataSpec | null;
  allowed_entry_offsets: number[];
  status_abi?: StatusAbiMode;
  step_contract?: StepContract;
  abi: {
    params: ContractParam[];
    returns: ContractReturn[];
    clobbers: string[];
    preserves: string[];
    stack_bytes: number;
    stack_align: 8 | 16;
    recursion?: RecursionSpec;
  };
  memory: {
    side_effect_class: SideEffectClass;
    disjoint_pairs: [string, string][];
    writes_only_declared_params: boolean;
  };
  termination: {
    kind: TerminationKind;
    max_iterations: SpanExpr | null;
  };
};

export type ManifestFileEntry = {
  path: string;
  sha256: string;
};

export type BundleManifest = {
  schema: ManifestSchema;
  kind: CatalogItemKind;
  id: string;
  version: string;
  files: ManifestFileEntry[];
  bundle_digest: string;
  /** Digest of the bundle's test fixtures, which the artifact seal does not cover. */
  tests_digest: string | null;
};

export type SchemaIssue = {
  path: string;
  message: string;
};

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: SchemaIssue[] };

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const ROUTINE_ID_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*$/;
const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const IDENT_RE = /^[a-z][a-z0-9_]*$/;
const VALID_ALIGN: readonly number[] = [1, 2, 4, 8, 16, 32, 64];
const VALID_WIDTH: readonly number[] = [8, 16, 32, 64];

/**
 * The bundle-relative names of a routine's per-architecture files. They come from the
 * architecture descriptor, so a bundle and the verifier that reads it agree on one layout.
 */
export const ARCH_CODE_BIN: string = X86_64_ARCH.codeBinFile;
export const ARCH_CODE_HEX: string = X86_64_ARCH.codeHexFile;
export const ARCH_RODATA_BIN: string = X86_64_ARCH.rodataBin;
export const ARCH_RODATA_HEX: string = X86_64_ARCH.rodataHex;
export const ARCH_CONVENTION_MD: string = X86_64_ARCH.conventionMd;
export const ARCH_PROOF_CARD_MD: string = X86_64_ARCH.proofCardMd;

export function requiredBundleFilesFor(arch: ArchDescriptor = DEFAULT_ARCH): readonly string[] {
  return [
    "intent.md",
    "contract.json",
    "tests/public.json",
    arch.conventionMd,
    arch.codeHexFile,
    arch.proofCardMd,
  ];
}

export function optionalBundleFilesFor(arch: ArchDescriptor = DEFAULT_ARCH): readonly string[] {
  const slash = arch.codeHexFile.indexOf("/");
  const archDir = slash > 0 ? arch.codeHexFile.slice(0, slash) : "x86_64";
  return [
    arch.rodataHex,
    arch.codeBinFile,
    arch.rodataBin,
    "spec.json",
    "deps.json",
    "proof/" + archDir + "/proof.json",
  ];
}

/**
 * The architecture directory of a bundle's per-architecture files: the parent of the
 * descriptor's `<dir>/code.hex`, which is also the directory a `zerolang-manifest-v2`
 * bundle uses under `src/` and `proof/`.
 */
export function anatomyArchDir(arch: ArchDescriptor = DEFAULT_ARCH): string {
  const slash = arch.codeHexFile.indexOf("/");
  return slash > 0 ? arch.codeHexFile.slice(0, slash) : arch.codeHexFile;
}

/**
 * The path a manifest seals a routine's code under: the legacy `<arch>/code.hex`, or, for a
 * `zerolang-manifest-v2` bundle that keeps its bytes in the anatomy layout, the single
 * `src/<arch>/<name>.hex` it lists. Returns `null` when the manifest seals neither.
 */
export function manifestCodeHexRelPath(
  sealedPaths: readonly string[],
  arch: ArchDescriptor = DEFAULT_ARCH,
): string | null {
  if (sealedPaths.indexOf("code.hex") >= 0) return "code.hex";
  if (sealedPaths.indexOf(arch.codeHexFile) >= 0) return arch.codeHexFile;
  const srcPrefix = "src/" + anatomyArchDir(arch) + "/";
  let found: string | null = null;
  for (let i = 0; i < sealedPaths.length; i++) {
    const path = sealedPaths[i] as string;
    if (!path.startsWith(srcPrefix) || !path.endsWith(".hex")) continue;
    if (path.endsWith(".rodata.hex")) continue;
    if (found !== null) return null;
    found = path;
  }
  return found;
}

export const REQUIRED_BUNDLE_FILES: readonly string[] = requiredBundleFilesFor(X86_64_ARCH);

const OPTIONAL_BUNDLE_FILES: readonly string[] = optionalBundleFilesFor(X86_64_ARCH);

function checkAllowedKeys(
  obj: JsonObject,
  allowed: readonly string[],
  basePath: string,
  errors: SchemaIssue[],
): void {
  for (const key of obj.keys) {
    if (allowed.indexOf(key) < 0) {
      errors.push({ path: basePath.length > 0 ? basePath + "." + key : key, message: "unknown field" });
    }
  }
}

function isReg64(value: string | null, arch: ArchDescriptor = DEFAULT_ARCH): value is string {
  return value !== null && arch.gpr64.indexOf(value) >= 0;
}

function isRegXmm(value: string | null, arch: ArchDescriptor = DEFAULT_ARCH): value is string {
  return (
    value !== null &&
    (arch.vectorRegs.indexOf(value) >= 0 || arch.vectorRegsExt.indexOf(value) >= 0)
  );
}

/** AVX-512 opmask register (`k0`-`k7`): architectural registers a masked routine may write. */
function isRegKmask(value: string | null): value is string {
  return value !== null && /^k[0-7]$/.test(value);
}

/** Maximum byte offset above `entry_sp` for a contract stack-passed parameter slot. */
export const MAX_CONTRACT_STACK_PARAM_OFFSET = 4096;

/**
 * Parses a contract stack-passed parameter location (`"stack:+<disp>"` or `"stack_u64:+<disp>"`)
 * into its byte offset above `entry_sp`. Enforces 8-byte alignment, bounds `[arch.callReturnPushBytes, 4096]`,
 * and unwaivable exclusion of `[0, arch.callReturnPushBytes)` (the x86-64 return-address slot).
 */
export function parseContractStackParamOffset(
  reg: string | null,
  arch: ArchDescriptor = DEFAULT_ARCH,
): number | null {
  if (reg === null) return null;
  let numStr: string;
  if (reg.startsWith("stack:+")) {
    numStr = reg.slice(7);
  } else if (reg.startsWith("stack_u64:+")) {
    numStr = reg.slice(11);
  } else {
    return null;
  }
  if (numStr.length === 0 || numStr.length > 5) return null;
  for (let i = 0; i < numStr.length; i++) {
    const ch = numStr.charCodeAt(i);
    if (ch < 48 || ch > 57) return null;
  }
  const disp = Number(numStr);
  if (
    !Number.isInteger(disp) ||
    disp < arch.callReturnPushBytes ||
    disp > MAX_CONTRACT_STACK_PARAM_OFFSET ||
    disp % 8 !== 0
  ) {
    return null;
  }
  return disp;
}

/**
 * Returns true if `name` matches any architectural register identifier on `arch`
 * (GPR, vector, or opmask), so parameter names can never shadow register references
 * such as `same_as_param` or `max_param`.
 */
export function isArchGprName(name: string, arch: ArchDescriptor = DEFAULT_ARCH): boolean {
  return isReg64(name, arch);
}

/**
 * Returns the first parameter whose `name` shadows another architectural GPR or another
 * declared parameter register on the contract's target architecture, or `null` otherwise.
 */
export function findShadowedParamRegister(
  contract: RoutineContract,
): { readonly paramReg: string; readonly paramName: string } | null {
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  for (let i = 0; i < contract.abi.params.length; i++) {
    const p = contract.abi.params[i]!;
    if (p.name !== p.reg && isArchGprName(p.name, arch)) {
      return { paramReg: p.reg, paramName: p.name };
    }
    for (let j = 0; j < contract.abi.params.length; j++) {
      if (i !== j && contract.abi.params[j]!.reg === p.name) {
        return { paramReg: p.reg, paramName: p.name };
      }
    }
  }
  return null;
}

function parseIntLimit(val: JsonValue | null): IntLimit | null {
  const num = asSafeInt(val);
  if (num !== null) {
    return num;
  }
  const str = asString(val);
  if (
    str === "profile.max_input_bytes" ||
    str === "profile.max_copy_bytes" ||
    str === "profile.max_tracked" ||
    str === "profile.max_u64"
  ) {
    return str;
  }
  return null;
}

function parseSpanExpr(
  raw: JsonValue | null,
  path: string,
  intParamRegs: readonly string[],
  depth: number,
  errors: SchemaIssue[],
): SpanExpr | null {
  if (depth > MAX_SPAN_DEPTH) {
    errors.push({ path, message: "span expression exceeds maximum nesting depth" });
    return null;
  }
  const obj = asObj(raw);
  if (obj === null) {
    errors.push({ path, message: "span expression must be an object" });
    return null;
  }
  const op = asString(objGet(obj, "op"));
  if (op === "const") {
    checkAllowedKeys(obj, ["op", "value"], path, errors);
    const val = asSafeInt(objGet(obj, "value"));
    if (val === null || val < 0 || val > 0xffffffff) {
      errors.push({ path: path + ".value", message: "const span must be an integer in [0, 0xffffffff]" });
      return null;
    }
    return { op: "const", value: val };
  }
  if (op === "param") {
    checkAllowedKeys(obj, ["op", "reg"], path, errors);
    const reg = asString(objGet(obj, "reg"));
    if (reg === null || intParamRegs.indexOf(reg) < 0) {
      errors.push({
        path: path + ".reg",
        message: "param span must reference a declared integer parameter register",
      });
      return null;
    }
    return { op: "param", reg };
  }
  if (op === "add" || op === "sub" || op === "mul" || op === "min" || op === "max") {
    checkAllowedKeys(obj, ["op", "a", "b"], path, errors);
    const a = parseSpanExpr(objGet(obj, "a"), path + ".a", intParamRegs, depth + 1, errors);
    const b = parseSpanExpr(objGet(obj, "b"), path + ".b", intParamRegs, depth + 1, errors);
    if (a === null || b === null) {
      return null;
    }
    return { op, a, b };
  }
  if (op === "div_const") {
    checkAllowedKeys(obj, ["op", "a", "divisor"], path, errors);
    const a = parseSpanExpr(objGet(obj, "a"), path + ".a", intParamRegs, depth + 1, errors);
    const divisor = asSafeInt(objGet(obj, "divisor"));
    if (divisor === null || divisor < 1 || divisor > 0xffffffff) {
      errors.push({ path: path + ".divisor", message: "div_const divisor must be an integer in [1, 0xffffffff]" });
      return null;
    }
    if (a === null) {
      return null;
    }
    return { op: "div_const", a, divisor };
  }
  if (op === "shr_const") {
    checkAllowedKeys(obj, ["op", "a", "shift"], path, errors);
    const a = parseSpanExpr(objGet(obj, "a"), path + ".a", intParamRegs, depth + 1, errors);
    const shift = asSafeInt(objGet(obj, "shift"));
    if (shift === null || shift < 0 || shift > MAX_SPAN_SHIFT) {
      errors.push({
        path: path + ".shift",
        message: `shr_const shift must be an integer in [0, ${String(MAX_SPAN_SHIFT)}]`,
      });
      return null;
    }
    if (a === null) {
      return null;
    }
    return { op: "shr_const", a, shift };
  }
  if (op === "align_up") {
    checkAllowedKeys(obj, ["op", "a", "align"], path, errors);
    const a = parseSpanExpr(objGet(obj, "a"), path + ".a", intParamRegs, depth + 1, errors);
    const align = asSafeInt(objGet(obj, "align"));
    if (align === null || align < 1 || align > MAX_SPAN_ALIGN_UP || (align & (align - 1)) !== 0) {
      errors.push({
        path: path + ".align",
        message: `align_up align must be a power of two in [1, ${String(MAX_SPAN_ALIGN_UP)}]`,
      });
      return null;
    }
    if (a === null) {
      return null;
    }
    return { op: "align_up", a, align };
  }
  errors.push({
    path: path + ".op",
    message: "unsupported span operator (expected const, param, add, sub, mul, div_const, shr_const, min, max, or align_up)",
  });
  return null;
}

function parseRegions(raw: JsonValue | null, path: string, errors: SchemaIssue[]): RegionId[] | null {
  const arr = asArr(raw);
  if (arr === null || arr.length === 0) {
    errors.push({ path, message: "regions must be a non-empty array" });
    return null;
  }
  const out: RegionId[] = [];
  for (let i = 0; i < arr.length; i++) {
    const item = asString(arr[i] as JsonValue);
    if (item === null || (REGION_IDS as readonly string[]).indexOf(item) < 0) {
      errors.push({ path: path + "[" + String(i) + "]", message: "unknown memory region" });
      continue;
    }
    if (out.indexOf(item as RegionId) >= 0) {
      errors.push({ path: path + "[" + String(i) + "]", message: "duplicate memory region" });
      continue;
    }
    out.push(item as RegionId);
  }
  return out;
}

function isSyscallClass(effect: SideEffectClass): boolean {
  return effect.startsWith("syscall:");
}

export function validateContract(raw: JsonValue): ValidationResult<RoutineContract> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "contract must be a JSON object" }] };
  }

  const rawSchema = asString(objGet(root, "schema"));
  const schema: ContractSchema =
    rawSchema === CONTRACT_SCHEMA_V2 ? CONTRACT_SCHEMA_V2 : CONTRACT_SCHEMA;
  const isV2 = rawSchema === CONTRACT_SCHEMA_V2;
  if (rawSchema !== CONTRACT_SCHEMA && rawSchema !== CONTRACT_SCHEMA_V2) {
    errors.push({ path: "schema", message: `schema must be "${CONTRACT_SCHEMA}" or "${CONTRACT_SCHEMA_V2}"` });
  }

  checkAllowedKeys(
    root,
    isV2
      ? [
          "schema",
          "id",
          "version",
          "target",
          "isa_profile",
          "verification_mode",
          "code_sha256",
          "code_bytes",
          "rodata",
          "allowed_entry_offsets",
          "status_abi",
          "step_contract",
          "abi",
          "memory",
          "termination",
        ]
      : [
          "schema",
          "id",
          "version",
          "target",
          "isa_profile",
          "verification_mode",
          "code_sha256",
          "code_bytes",
          "rodata",
          "allowed_entry_offsets",
          "abi",
          "memory",
          "termination",
        ],
    "",
    errors,
  );
  const id = asString(objGet(root, "id"));
  if (id === null || !ROUTINE_ID_RE.test(id)) {
    errors.push({ path: "id", message: "id must match <domain>/<name> (lowercase ASCII)" });
  }
  const version = asString(objGet(root, "version"));
  if (version === null || !SEMVER_RE.test(version)) {
    errors.push({ path: "version", message: "version must be strict semver X.Y.Z" });
  }
  const targetStr = asString(objGet(root, "target"));
  const resolvedArch = targetStr === null ? null : archById(targetStr);
  if (resolvedArch === null) {
    errors.push({ path: "target", message: `target must be one of "linux-x86_64", "linux-aarch64"` });
  }
  const arch: ArchDescriptor = resolvedArch ?? DEFAULT_ARCH;
  const isaProfile = asString(objGet(root, "isa_profile"));
  if (isaProfile === null || isaProfile.length === 0) {
    errors.push({ path: "isa_profile", message: "isa_profile must be a non-empty string" });
  } else if (isaProfile.indexOf("+") >= 0) {
    const parsedProfile = parseProfileSpec(isaProfile);
    if (parsedProfile === null || (resolvedArch !== null && parsedProfile.arch !== resolvedArch.id)) {
      errors.push({
        path: "isa_profile",
        message: `isa_profile "${isaProfile}" has an unknown base profile or unsupported feature for ${arch.id}`,
      });
    }
  }
  const mode = asString(objGet(root, "verification_mode"));
  if (mode !== "self_verified" && mode !== "audited_syscall_primitive") {
    errors.push({
      path: "verification_mode",
      message: 'verification_mode must be "self_verified" or "audited_syscall_primitive"',
    });
  }
  const codeSha = asString(objGet(root, "code_sha256"));
  if (codeSha === null || !SHA256_RE.test(codeSha)) {
    errors.push({ path: "code_sha256", message: "code_sha256 must be sha256:<64 lowercase hex>" });
  }
  const codeBytes = asSafeInt(objGet(root, "code_bytes"));
  if (codeBytes === null || codeBytes <= 0 || codeBytes > 65536) {
    errors.push({ path: "code_bytes", message: "code_bytes must be an integer in [1, 65536]" });
  }

  let rodata: RodataSpec | null = null;
  const rawRodata = objGet(root, "rodata");
  if (rawRodata === null) {
    errors.push({ path: "rodata", message: "rodata must be explicitly null or an object" });
  } else if (rawRodata.kind !== "null") {
    const rd = asObj(rawRodata);
    if (rd === null) {
      errors.push({ path: "rodata", message: "rodata must be null or an object" });
    } else {
      checkAllowedKeys(rd, ["sha256", "bytes", "align", "pc_rel_offset"], "rodata", errors);
      const rSha = asString(objGet(rd, "sha256"));
      const rBytes = asSafeInt(objGet(rd, "bytes"));
      const rAlign = asSafeInt(objGet(rd, "align"));
      const rawPcRel = objGet(rd, "pc_rel_offset");
      let pcRelOffset: number | undefined = undefined;
      if (rSha === null || !SHA256_RE.test(rSha)) {
        errors.push({ path: "rodata.sha256", message: "rodata.sha256 must be sha256:<64 lowercase hex>" });
      }
      if (rBytes === null || rBytes <= 0 || rBytes > 1048576) {
        errors.push({ path: "rodata.bytes", message: "rodata.bytes must be an integer in [1, 1048576]" });
      }
      if (rAlign === null || VALID_ALIGN.indexOf(rAlign) < 0) {
        errors.push({ path: "rodata.align", message: "rodata.align must be a power of two in [1..64]" });
      }
      if (rawPcRel !== null && rawPcRel.kind !== "null") {
        const off = asSafeInt(rawPcRel);
        if (off === null || off < -MAX_RODATA_PC_REL_OFFSET || off > MAX_RODATA_PC_REL_OFFSET) {
          errors.push({
            path: "rodata.pc_rel_offset",
            message: `rodata.pc_rel_offset must be an integer in [-${String(MAX_RODATA_PC_REL_OFFSET)}, ${String(MAX_RODATA_PC_REL_OFFSET)}]`,
          });
        } else if (rAlign !== null && VALID_ALIGN.indexOf(rAlign) >= 0 && off % rAlign !== 0) {
          errors.push({
            path: "rodata.pc_rel_offset",
            message: `rodata.pc_rel_offset (${String(off)}) must be a multiple of rodata.align (${String(rAlign)})`,
          });
        } else if (
          codeBytes !== null &&
          rBytes !== null &&
          !(off + rBytes <= 0 || off >= codeBytes)
        ) {
          errors.push({
            path: "rodata.pc_rel_offset",
            message: `rodata range [${String(off)}, ${String(off + rBytes)}) must not overlap code range [0, ${String(codeBytes)})`,
          });
        } else {
          pcRelOffset = off;
        }
      }
      if (rSha !== null && rBytes !== null && rAlign !== null && VALID_ALIGN.indexOf(rAlign) >= 0) {
        if (pcRelOffset !== undefined) {
          rodata = { sha256: rSha, bytes: rBytes, align: rAlign as 1 | 2 | 4 | 8 | 16 | 32 | 64, pc_rel_offset: pcRelOffset };
        } else {
          rodata = { sha256: rSha, bytes: rBytes, align: rAlign as 1 | 2 | 4 | 8 | 16 | 32 | 64 };
        }
      }
    }
  }

  const entryOffsets: number[] = [];
  const rawOffsets = asArr(objGet(root, "allowed_entry_offsets"));
  if (rawOffsets === null || rawOffsets.length === 0) {
    errors.push({ path: "allowed_entry_offsets", message: "allowed_entry_offsets must be a non-empty array" });
  } else {
    let prev = -1;
    for (let i = 0; i < rawOffsets.length; i++) {
      const off = asSafeInt(rawOffsets[i] as JsonValue);
      if (off === null || off < 0 || (codeBytes !== null && off >= codeBytes)) {
        errors.push({
          path: "allowed_entry_offsets[" + String(i) + "]",
          message: "entry offset must be an integer in [0, code_bytes - 1]",
        });
        continue;
      }
      if (off <= prev) {
        errors.push({
          path: "allowed_entry_offsets[" + String(i) + "]",
          message: "allowed_entry_offsets must be strictly increasing and unique",
        });
        continue;
      }
      prev = off;
      entryOffsets.push(off);
    }
    if (entryOffsets.length > 0 && entryOffsets[0] !== 0) {
      errors.push({ path: "allowed_entry_offsets[0]", message: "offset 0 must be an allowed entry offset" });
    }
  }

  // ABI section
  const params: ContractParam[] = [];
  const returns: ContractReturn[] = [];
  const clobbers: string[] = [];
  const preserves: string[] = [];
  let stackBytes = 0;
  let stackAlign: 8 | 16 = 8;
  let recursion: RecursionSpec | undefined = undefined;

  const intParamRegs: string[] = [];
  const ptrParamRegs: string[] = [];
  const noCaptureParamRegs: string[] = [];

  const abiObj = asObj(objGet(root, "abi"));
  if (abiObj === null) {
    errors.push({ path: "abi", message: "abi must be an object" });
  } else {
    checkAllowedKeys(
      abiObj,
      ["params", "returns", "clobbers", "preserves", "stack_bytes", "stack_align", "recursion"],
      "abi",
      errors,
    );

    const rawParams = asArr(objGet(abiObj, "params"));
    if (rawParams === null) {
      errors.push({ path: "abi.params", message: "abi.params must be an array" });
    } else {
      // Pass 1: collect integer and pointer parameter registers (and caller-stack slots) so span
      // expressions can reference them regardless of parameter order.
      for (let i = 0; i < rawParams.length; i++) {
        const item = asObj(rawParams[i] as JsonValue);
        if (item === null) continue;
        const reg = asString(objGet(item, "reg"));
        const kind = asString(objGet(item, "kind"));
        const isValidScalarLoc =
          (isReg64(reg, arch) && reg !== arch.stackReg) ||
          parseContractStackParamOffset(reg, arch) !== null;
        if (isValidScalarLoc && reg !== null) {
          if (kind === "int" && intParamRegs.indexOf(reg) < 0) {
            intParamRegs.push(reg);
          } else if ((kind === "ptr" || kind === "struct_ptr") && ptrParamRegs.indexOf(reg) < 0) {
            ptrParamRegs.push(reg);
          }
        }
      }

      const seenParamRegs: string[] = [];
      const seenStackOffsets: number[] = [];
      const seenParamNames: string[] = [];
      for (let i = 0; i < rawParams.length; i++) {
        const pPath = "abi.params[" + String(i) + "]";
        const item = asObj(rawParams[i] as JsonValue);
        if (item === null) {
          errors.push({ path: pPath, message: "param must be an object" });
          continue;
        }
        const reg = asString(objGet(item, "reg"));
        const kind = asString(objGet(item, "kind"));
        const isFloatKind = kind === "f32" || kind === "f64" || kind === "vec4f";
        const stackOff = isFloatKind ? null : parseContractStackParamOffset(reg, arch);
        if (isFloatKind) {
          if (!isV2) {
            errors.push({ path: pPath + ".kind", message: 'float parameters require "zerolang-contract-v2"' });
            continue;
          }
          if (!profileAllowsVector(isaProfile)) {
            errors.push({ path: pPath + ".kind", message: 'float parameters require a vector isa_profile such as "zerolang-simd-v1" or "zerolang-neon-arm64-v1"' });
            continue;
          }
          if (!isRegXmm(reg, arch)) {
            errors.push({ path: pPath + ".reg", message: "float param reg must be a vector register for " + arch.id });
            continue;
          }
        } else if (stackOff === null && (!isReg64(reg, arch) || reg === arch.stackReg)) {
          errors.push({
            path: pPath + ".reg",
            message:
              "param reg must be a 64-bit GPR other than " +
              arch.stackReg +
              " or an 8-byte-aligned stack slot stack:+<offset> (>= " +
              String(arch.callReturnPushBytes) +
              ")",
          });
          continue;
        }
        if (reg === null) {
          errors.push({ path: pPath + ".reg", message: "param reg must be a string" });
          continue;
        }
        if (seenParamRegs.indexOf(reg) >= 0) {
          errors.push({ path: pPath + ".reg", message: "duplicate parameter register " + reg });
          continue;
        }
        if (stackOff !== null) {
          if (seenStackOffsets.indexOf(stackOff) >= 0) {
            errors.push({
              path: pPath + ".reg",
              message: "duplicate caller stack parameter offset +" + String(stackOff),
            });
            continue;
          }
          seenStackOffsets.push(stackOff);
        }
        seenParamRegs.push(reg);

        const name = asString(objGet(item, "name"));
        if (name === null || !IDENT_RE.test(name)) {
          errors.push({ path: pPath + ".name", message: "param name must be a lowercase identifier" });
          continue;
        }
        if (seenParamNames.indexOf(name) >= 0) {
          errors.push({ path: pPath + ".name", message: "duplicate parameter name " + name });
          continue;
        }
        if (name !== reg && isArchGprName(name, arch)) {
          errors.push({
            path: pPath + ".name",
            message: "param name " + name + " shadows another register name for " + arch.id,
          });
          continue;
        }
        seenParamNames.push(name);

        if (kind === "f32" || kind === "f64" || kind === "vec4f") {
          checkAllowedKeys(item, ["reg", "name", "kind", "finite_only"], pPath, errors);
          const rawFinite = objGet(item, "finite_only");
          let finiteOnly: boolean | undefined = undefined;
          if (rawFinite !== null) {
            const b = asBool(rawFinite);
            if (b === null) {
              errors.push({ path: pPath + ".finite_only", message: "finite_only must be a boolean" });
            } else {
              finiteOnly = b;
            }
          }
          const fp: FloatParam = { reg: reg as string, name, kind };
          if (finiteOnly !== undefined) {
            fp.finite_only = finiteOnly;
          }
          params.push(fp);
        } else if (kind === "int") {
          checkAllowedKeys(item, ["reg", "name", "kind", "width", "signed", "min", "max"], pPath, errors);
          const width = asSafeInt(objGet(item, "width"));
          const signed = asBool(objGet(item, "signed"));
          const min = asSafeInt(objGet(item, "min"));
          const max = parseIntLimit(objGet(item, "max"));
          if (width === null || VALID_WIDTH.indexOf(width) < 0) {
            errors.push({ path: pPath + ".width", message: "width must be 8, 16, 32, or 64" });
          }
          if (signed === null) {
            errors.push({ path: pPath + ".signed", message: "signed must be a boolean" });
          }
          if (min === null) {
            errors.push({ path: pPath + ".min", message: "min must be an exact integer" });
          }
          if (max === null) {
            errors.push({ path: pPath + ".max", message: "max must be an exact integer or profile limit" });
          }
          if (max === "profile.max_u64" && (width !== 64 || signed !== false)) {
            errors.push({
              path: pPath + ".max",
              message: 'max "profile.max_u64" requires width 64 and signed false',
            });
          }
          if (min !== null && typeof max === "number" && min > max) {
            errors.push({ path: pPath + ".min", message: "min cannot exceed max" });
          }
          if (width !== null && VALID_WIDTH.indexOf(width) >= 0 && signed !== null && min !== null && max !== null) {
            params.push({
              reg,
              name,
              kind: "int",
              width: width as 8 | 16 | 32 | 64,
              signed,
              min,
              max,
            });
          }
        } else if (kind === "ptr" || kind === "struct_ptr") {
          const allowedKeys =
            kind === "ptr"
              ? ["reg", "name", "kind", "access", "regions", "span_bytes", "align", "nullable", "exact_rodata_digest", "no_capture"]
              : ["reg", "name", "kind", "struct_type", "access", "regions", "span_bytes", "align", "nullable", "no_capture"];
          checkAllowedKeys(item, allowedKeys, pPath, errors);

          const access = asString(objGet(item, "access"));
          if (access !== "read" && access !== "write" && access !== "readwrite") {
            errors.push({ path: pPath + ".access", message: 'access must be "read", "write", or "readwrite"' });
          }
          const regions = parseRegions(objGet(item, "regions"), pPath + ".regions", errors);
          const span = parseSpanExpr(objGet(item, "span_bytes"), pPath + ".span_bytes", intParamRegs, 0, errors);
          const align = asSafeInt(objGet(item, "align"));
          if (align === null || VALID_ALIGN.indexOf(align) < 0) {
            errors.push({ path: pPath + ".align", message: "align must be a power of two in [1..64]" });
          }
          const nullable = asBool(objGet(item, "nullable"));
          if (nullable === null) {
            errors.push({ path: pPath + ".nullable", message: "nullable must be a boolean" });
          }
          const rawNoCapture = objGet(item, "no_capture");
          let noCapture: boolean | undefined = undefined;
          if (rawNoCapture !== null) {
            const b = asBool(rawNoCapture);
            if (b === null) {
              errors.push({ path: pPath + ".no_capture", message: "no_capture must be a boolean" });
            } else {
              noCapture = b;
              if (b && noCaptureParamRegs.indexOf(reg) < 0) {
                noCaptureParamRegs.push(reg);
              }
            }
          }

          if (kind === "ptr") {
            const rawDigest = objGet(item, "exact_rodata_digest");
            let exactDigest: string | undefined = undefined;
            if (rawDigest !== null) {
              const dStr = asString(rawDigest);
              if (dStr === null || !SHA256_RE.test(dStr)) {
                errors.push({
                  path: pPath + ".exact_rodata_digest",
                  message: "exact_rodata_digest must be sha256:<64 lowercase hex>",
                });
              } else {
                exactDigest = dStr;
              }
            }
            if (
              (access === "read" || access === "write" || access === "readwrite") &&
              regions !== null &&
              span !== null &&
              align !== null &&
              VALID_ALIGN.indexOf(align) >= 0 &&
              nullable !== null
            ) {
              const entry: PtrParam = {
                reg,
                name,
                kind: "ptr",
                access,
                regions,
                span_bytes: span,
                align: align as 1 | 2 | 4 | 8 | 16 | 32 | 64,
                nullable,
              };
              if (exactDigest !== undefined) {
                entry.exact_rodata_digest = exactDigest;
              }
              if (noCapture !== undefined) {
                entry.no_capture = noCapture;
              }
              params.push(entry);
            }
          } else {
            const structType = asString(objGet(item, "struct_type"));
            if (structType === null || structType.length === 0) {
              errors.push({ path: pPath + ".struct_type", message: "struct_type must be a non-empty string" });
            }
            if (
              structType !== null &&
              structType.length > 0 &&
              (access === "read" || access === "write" || access === "readwrite") &&
              regions !== null &&
              span !== null &&
              align !== null &&
              VALID_ALIGN.indexOf(align) >= 0 &&
              nullable !== null
            ) {
              const entry: StructPtrParam = {
                reg,
                name,
                kind: "struct_ptr",
                struct_type: structType,
                access,
                regions,
                span_bytes: span,
                align: align as 1 | 2 | 4 | 8 | 16 | 32 | 64,
                nullable,
              };
              if (noCapture !== undefined) {
                entry.no_capture = noCapture;
              }
              params.push(entry);
            }
          }
        } else {
          errors.push({ path: pPath + ".kind", message: 'param kind must be "int", "ptr", or "struct_ptr"' });
        }
      }
    }

    const rawReturns = asArr(objGet(abiObj, "returns"));
    if (rawReturns === null) {
      errors.push({ path: "abi.returns", message: "abi.returns must be an array" });
    } else {
      const seenRetRegs: string[] = [];
      const seenRetNames: string[] = [];
      for (let i = 0; i < rawReturns.length; i++) {
        const rPath = "abi.returns[" + String(i) + "]";
        const item = asObj(rawReturns[i] as JsonValue);
        if (item === null) {
          errors.push({ path: rPath, message: "return entry must be an object" });
          continue;
        }
        const reg = asString(objGet(item, "reg"));
        const kind = asString(objGet(item, "kind"));
        const isFloatKind = kind === "f32" || kind === "f64" || kind === "vec4f";
        if (isFloatKind) {
          if (!isV2) {
            errors.push({ path: rPath + ".kind", message: 'float returns require "zerolang-contract-v2"' });
            continue;
          }
          if (!profileAllowsVector(isaProfile)) {
            errors.push({ path: rPath + ".kind", message: 'float returns require a vector isa_profile such as "zerolang-simd-v1" or "zerolang-neon-arm64-v1"' });
            continue;
          }
          if (!isRegXmm(reg, arch)) {
            errors.push({ path: rPath + ".reg", message: "float return reg must be a vector register for " + arch.id });
            continue;
          }
        } else if (!isReg64(reg, arch) || reg === arch.stackReg) {
          errors.push({ path: rPath + ".reg", message: "return reg must be a 64-bit GPR other than " + arch.stackReg });
          continue;
        }
        if (seenRetRegs.indexOf(reg as string) >= 0) {
          errors.push({ path: rPath + ".reg", message: "duplicate return register " + (reg as string) });
          continue;
        }
        seenRetRegs.push(reg as string);

        const name = asString(objGet(item, "name"));
        if (name === null || !IDENT_RE.test(name)) {
          errors.push({ path: rPath + ".name", message: "return name must be a lowercase identifier" });
          continue;
        }
        if (seenRetNames.indexOf(name) >= 0) {
          errors.push({ path: rPath + ".name", message: "duplicate return name " + name });
          continue;
        }
        seenRetNames.push(name);

        if (kind === "f32" || kind === "f64" || kind === "vec4f") {
          checkAllowedKeys(item, ["reg", "name", "kind", "finite_only"], rPath, errors);
          const rawFinite = objGet(item, "finite_only");
          let finiteOnly: boolean | undefined = undefined;
          if (rawFinite !== null) {
            const b = asBool(rawFinite);
            if (b === null) {
              errors.push({ path: rPath + ".finite_only", message: "finite_only must be a boolean" });
            } else {
              finiteOnly = b;
            }
          }
          const fr: FloatReturn = { reg: reg as string, name, kind };
          if (finiteOnly !== undefined) {
            fr.finite_only = finiteOnly;
          }
          returns.push(fr);
        } else if (kind === "int") {
          checkAllowedKeys(item, ["reg", "name", "kind", "width", "signed", "min", "max", "max_param"], rPath, errors);
          const width = asSafeInt(objGet(item, "width"));
          const signed = asBool(objGet(item, "signed"));
          const min = asSafeInt(objGet(item, "min"));
          const max = parseIntLimit(objGet(item, "max"));
          const rawMaxParam = objGet(item, "max_param");
          let maxParam: string | undefined = undefined;
          if (rawMaxParam !== null) {
            const mp = asString(rawMaxParam);
            if (mp === null || intParamRegs.indexOf(mp) < 0) {
              errors.push({
                path: rPath + ".max_param",
                message: "max_param must reference a declared integer parameter register",
              });
            } else {
              maxParam = mp;
            }
          }
          if (width === null || VALID_WIDTH.indexOf(width) < 0) {
            errors.push({ path: rPath + ".width", message: "width must be 8, 16, 32, or 64" });
          }
          if (signed === null) {
            errors.push({ path: rPath + ".signed", message: "signed must be a boolean" });
          }
          if (min === null) {
            errors.push({ path: rPath + ".min", message: "min must be an exact integer" });
          }
          if (max === null) {
            errors.push({ path: rPath + ".max", message: "max must be an exact integer or profile limit" });
          }
          if (max === "profile.max_u64" && (width !== 64 || signed !== false)) {
            errors.push({
              path: rPath + ".max",
              message: 'max "profile.max_u64" requires width 64 and signed false',
            });
          }
          if (min !== null && typeof max === "number" && min > max) {
            errors.push({ path: rPath + ".min", message: "min cannot exceed max" });
          }
          if (width !== null && VALID_WIDTH.indexOf(width) >= 0 && signed !== null && min !== null && max !== null) {
            const ret: IntReturn = {
              reg,
              name,
              kind: "int",
              width: width as 8 | 16 | 32 | 64,
              signed,
              min,
              max,
            };
            if (maxParam !== undefined) {
              ret.max_param = maxParam;
            }
            returns.push(ret);
          }
        } else if (kind === "ptr") {
          checkAllowedKeys(item, ["reg", "name", "kind", "region", "span_bytes", "nullable"], rPath, errors);
          const region = asString(objGet(item, "region"));
          if (region === null || (REGION_IDS as readonly string[]).indexOf(region) < 0) {
            errors.push({ path: rPath + ".region", message: "unknown memory region" });
          }
          const span = parseSpanExpr(objGet(item, "span_bytes"), rPath + ".span_bytes", intParamRegs, 0, errors);
          const nullable = asBool(objGet(item, "nullable"));
          if (nullable === null) {
            errors.push({ path: rPath + ".nullable", message: "nullable must be a boolean" });
          }
          if (
            region !== null &&
            (REGION_IDS as readonly string[]).indexOf(region) >= 0 &&
            span !== null &&
            nullable !== null
          ) {
            returns.push({
              reg,
              name,
              kind: "ptr",
              region: region as RegionId,
              span_bytes: span,
              nullable,
            });
          }
        } else if (kind === "ptr_alias") {
          checkAllowedKeys(item, ["reg", "name", "kind", "same_as_param"], rPath, errors);
          const sameAs = asString(objGet(item, "same_as_param"));
          if (sameAs === null || ptrParamRegs.indexOf(sameAs) < 0) {
            errors.push({
              path: rPath + ".same_as_param",
              message: "same_as_param must reference a declared pointer parameter register",
            });
          } else if (noCaptureParamRegs.indexOf(sameAs) >= 0) {
            errors.push({
              path: rPath + ".same_as_param",
              message: "ptr_alias return cannot alias a no_capture parameter",
            });
          } else {
            returns.push({ reg, name, kind: "ptr_alias", same_as_param: sameAs });
          }
        } else {
          errors.push({ path: rPath + ".kind", message: 'return kind must be "int", "ptr", or "ptr_alias"' });
        }
      }
    }

    const rawClobbers = asArr(objGet(abiObj, "clobbers"));
    const rawPreserves = asArr(objGet(abiObj, "preserves"));
    const allowXmm = isV2 && profileAllowsVector(isaProfile);
    const trackXmm = isV2 && profileTracksVectorPartition(isaProfile);
    const trackKmask = profileAllowsKmask(isaProfile);
    const isAllowedClobberReg = (item: string | null): item is string =>
      item !== null &&
      (item === "flags" || isReg64(item, arch) || (allowXmm && isRegXmm(item, arch)) || (trackKmask && isRegKmask(item)));

    if (rawClobbers === null) {
      errors.push({ path: "abi.clobbers", message: "abi.clobbers must be an array" });
    } else {
      for (let i = 0; i < rawClobbers.length; i++) {
        const item = asString(rawClobbers[i] as JsonValue);
        if (!isAllowedClobberReg(item)) {
          errors.push({
            path: "abi.clobbers[" + String(i) + "]",
            message: trackXmm
              ? 'expected a 64-bit GPR, an XMM register, or "flags"'
              : trackKmask
                ? 'expected a 64-bit GPR, an AVX-512 mask register, or "flags"'
                : 'expected a 64-bit GPR or "flags"',
          });
          continue;
        }
        if (clobbers.indexOf(item) >= 0) {
          errors.push({ path: "abi.clobbers[" + String(i) + "]", message: "duplicate clobber " + item });
          continue;
        }
        clobbers.push(item);
      }
    }
    if (rawPreserves === null) {
      errors.push({ path: "abi.preserves", message: "abi.preserves must be an array" });
    } else {
      for (let i = 0; i < rawPreserves.length; i++) {
        const item = asString(rawPreserves[i] as JsonValue);
        if (!isAllowedClobberReg(item)) {
          errors.push({
            path: "abi.preserves[" + String(i) + "]",
            message: trackXmm
              ? 'expected a 64-bit GPR, an XMM register, or "flags"'
              : trackKmask
                ? 'expected a 64-bit GPR, an AVX-512 mask register, or "flags"'
                : 'expected a 64-bit GPR or "flags"',
          });
          continue;
        }
        if (preserves.indexOf(item) >= 0) {
          errors.push({ path: "abi.preserves[" + String(i) + "]", message: "duplicate preserve " + item });
          continue;
        }
        preserves.push(item);
      }
    }

    if (rawClobbers !== null && rawPreserves !== null) {
      const universe: string[] = [];
      for (const r of arch.gpr64) universe.push(r);
      universe.push("flags");
      if (trackXmm) {
        for (const x of arch.vectorRegs) universe.push(x);
      }
      for (const entry of universe) {
        const inC = clobbers.indexOf(entry) >= 0;
        const inP = preserves.indexOf(entry) >= 0;
        if (inC && inP) {
          errors.push({ path: "abi", message: entry + " appears in both clobbers and preserves" });
        } else if (!inC && !inP) {
          errors.push({ path: "abi", message: entry + " must appear in either clobbers or preserves" });
        }
      }
      if (preserves.indexOf(arch.stackReg) < 0) {
        errors.push({ path: "abi.preserves", message: arch.stackReg + " must be in abi.preserves" });
      }
      for (const saved of arch.calleeSaved) {
        if (preserves.indexOf(saved) < 0) {
          errors.push({ path: "abi.preserves", message: "callee-saved register " + saved + " must be in abi.preserves" });
        }
      }
      // A callee-saved SIMD register (`v8`-`v15`, whose low 64 bits are `d8`-`d15`) belongs to
      // the caller: a routine may not list it as a clobber, and must list it as preserved.
      if (trackXmm) {
        for (const saved of arch.calleeSavedSimd) {
          if (clobbers.indexOf(saved) >= 0) {
            errors.push({
              path: "abi.clobbers",
              message: "callee-saved SIMD register " + saved + " must not be in abi.clobbers",
            });
          } else if (preserves.indexOf(saved) < 0) {
            errors.push({
              path: "abi.preserves",
              message: "callee-saved SIMD register " + saved + " must be in abi.preserves",
            });
          }
        }
      }
      for (const ret of returns) {
        if (preserves.indexOf(ret.reg) >= 0 && ret.kind !== "ptr_alias") {
          errors.push({
            path: "abi.returns",
            message: "return register " + ret.reg + " cannot also be listed in abi.preserves",
          });
        }
      }
    }

    const rawStack = asSafeInt(objGet(abiObj, "stack_bytes"));
    if (rawStack === null || rawStack < 0 || rawStack > MAX_CONTRACT_STACK_BYTES || rawStack % 8 !== 0) {
      errors.push({
        path: "abi.stack_bytes",
        message: `stack_bytes must be a multiple of 8 in [0, ${MAX_CONTRACT_STACK_BYTES}]`,
      });
    } else {
      stackBytes = rawStack;
    }

    const rawAlign = asSafeInt(objGet(abiObj, "stack_align"));
    if (rawAlign !== 8 && rawAlign !== 16) {
      errors.push({ path: "abi.stack_align", message: "stack_align must be 8 or 16" });
    } else {
      stackAlign = rawAlign;
    }

    const rawRecursion = objGet(abiObj, "recursion");
    if (rawRecursion !== null) {
      const recObj = asObj(rawRecursion);
      if (recObj === null) {
        errors.push({ path: "abi.recursion", message: "abi.recursion must be an object" });
      } else {
        checkAllowedKeys(recObj, ["measure_reg", "measure_expr", "max_depth", "frame_bytes"], "abi.recursion", errors);
        const rawMeasureReg = objGet(recObj, "measure_reg");
        const rawMeasureExpr = objGet(recObj, "measure_expr");
        const rawFrameBytes = objGet(recObj, "frame_bytes");
        const mDepth = asSafeInt(objGet(recObj, "max_depth"));

        const hasNonNegIntParam = (regName: string): boolean => {
          for (let pi = 0; pi < params.length; pi++) {
            const p = params[pi]!;
            if (p.reg === regName && p.kind === "int" && p.min >= 0) {
              return true;
            }
          }
          return false;
        };

        let mReg: string | undefined = undefined;
        let mExpr: RecursionMeasureExpr | undefined = undefined;
        let frameBytes: number | undefined = undefined;

        if (rawMeasureReg !== null && rawMeasureExpr !== null) {
          errors.push({
            path: "abi.recursion",
            message: "abi.recursion must declare either measure_reg or measure_expr, not both",
          });
        } else if (rawMeasureReg === null && rawMeasureExpr === null) {
          errors.push({
            path: "abi.recursion",
            message: "abi.recursion must declare either measure_reg or measure_expr",
          });
        } else if (rawMeasureReg !== null) {
          const parsedReg = asString(rawMeasureReg);
          if (parsedReg === null || parsedReg.length === 0) {
            errors.push({ path: "abi.recursion.measure_reg", message: "measure_reg must be a non-empty register name" });
          } else if (!hasNonNegIntParam(parsedReg)) {
            errors.push({
              path: "abi.recursion.measure_reg",
              message: "measure_reg " + parsedReg + " must name a declared non-negative int parameter in abi.params",
            });
          } else {
            mReg = parsedReg;
          }
        } else {
          const exprObj = asObj(rawMeasureExpr);
          if (exprObj === null) {
            errors.push({ path: "abi.recursion.measure_expr", message: "measure_expr must be an object" });
          } else {
            checkAllowedKeys(exprObj, ["op", "hi_reg", "lo_reg"], "abi.recursion.measure_expr", errors);
            const exprOp = asString(objGet(exprObj, "op"));
            const hiReg = asString(objGet(exprObj, "hi_reg"));
            const loReg = asString(objGet(exprObj, "lo_reg"));
            if (exprOp !== "sub") {
              errors.push({ path: "abi.recursion.measure_expr.op", message: 'measure_expr.op must be "sub"' });
            }
            if (hiReg === null || hiReg.length === 0) {
              errors.push({ path: "abi.recursion.measure_expr.hi_reg", message: "hi_reg must be a non-empty register name" });
            } else if (!hasNonNegIntParam(hiReg)) {
              errors.push({
                path: "abi.recursion.measure_expr.hi_reg",
                message: "hi_reg " + hiReg + " must name a declared non-negative int parameter in abi.params",
              });
            }
            if (loReg === null || loReg.length === 0) {
              errors.push({ path: "abi.recursion.measure_expr.lo_reg", message: "lo_reg must be a non-empty register name" });
            } else if (!hasNonNegIntParam(loReg)) {
              errors.push({
                path: "abi.recursion.measure_expr.lo_reg",
                message: "lo_reg " + loReg + " must name a declared non-negative int parameter in abi.params",
              });
            }
            if (hiReg !== null && loReg !== null && hiReg === loReg) {
              errors.push({
                path: "abi.recursion.measure_expr",
                message: "measure_expr hi_reg and lo_reg must be distinct registers",
              });
            }
            if (
              exprOp === "sub" &&
              hiReg !== null &&
              loReg !== null &&
              hiReg.length > 0 &&
              loReg.length > 0 &&
              hiReg !== loReg &&
              hasNonNegIntParam(hiReg) &&
              hasNonNegIntParam(loReg)
            ) {
              mExpr = { op: "sub", hi_reg: hiReg, lo_reg: loReg };
            }
          }
        }

        if (rawFrameBytes !== null) {
          const parsedFrame = asSafeInt(rawFrameBytes);
          if (parsedFrame === null || parsedFrame < 0 || parsedFrame > MAX_CONTRACT_STACK_BYTES) {
            errors.push({
              path: "abi.recursion.frame_bytes",
              message: `frame_bytes must be an integer in [0, ${MAX_CONTRACT_STACK_BYTES}]`,
            });
          } else {
            frameBytes = parsedFrame;
          }
        }

        if (mDepth === null || mDepth < 1 || mDepth > MAX_RECURSION_DEPTH) {
          errors.push({
            path: "abi.recursion.max_depth",
            message: `max_depth must be an integer in [1, ${MAX_RECURSION_DEPTH}]`,
          });
        }
        if ((mReg !== undefined || mExpr !== undefined) && mDepth !== null && mDepth >= 1 && mDepth <= MAX_RECURSION_DEPTH) {
          recursion = {
            ...(mReg !== undefined ? { measure_reg: mReg } : {}),
            ...(mExpr !== undefined ? { measure_expr: mExpr } : {}),
            max_depth: mDepth,
            ...(frameBytes !== undefined ? { frame_bytes: frameBytes } : {}),
          };
        }
      }
    }
  }

  // Memory section
  let sideEffect: SideEffectClass = "pure";
  const disjointPairs: [string, string][] = [];
  let writesOnlyDeclared = true;

  const memObj = asObj(objGet(root, "memory"));
  if (memObj === null) {
    errors.push({ path: "memory", message: "memory must be an object" });
  } else {
    checkAllowedKeys(memObj, ["side_effect_class", "disjoint_pairs", "writes_only_declared_params"], "memory", errors);
    const se = asString(objGet(memObj, "side_effect_class"));
    if (se === null || (SIDE_EFFECT_CLASSES as readonly string[]).indexOf(se) < 0) {
      errors.push({ path: "memory.side_effect_class", message: "unknown side_effect_class" });
    } else {
      sideEffect = se as SideEffectClass;
      if (mode === "self_verified" && isSyscallClass(sideEffect)) {
        errors.push({
          path: "memory.side_effect_class",
          message: "self_verified routines cannot declare a syscall side_effect_class",
        });
      }
      if (mode === "audited_syscall_primitive" && !isSyscallClass(sideEffect)) {
        errors.push({
          path: "memory.side_effect_class",
          message: "audited_syscall_primitive routines must declare a syscall:* side_effect_class",
        });
      }
      if (mode === "audited_syscall_primitive" && sideEffect !== "syscall:exit") {
        let missing = false;
        for (const reqReg of arch.syscallClobbers) {
          if (clobbers.indexOf(reqReg) < 0) {
            missing = true;
            break;
          }
        }
        if (missing) {
          errors.push({
            path: "abi.clobbers",
            message:
              "Linux " +
              arch.archName +
              " syscall primitives must list " +
              arch.syscallClobbers.join(" and ") +
              " in abi.clobbers",
          });
        }
      }
    }

    const rawPairs = asArr(objGet(memObj, "disjoint_pairs"));
    if (rawPairs === null) {
      errors.push({ path: "memory.disjoint_pairs", message: "disjoint_pairs must be an array" });
    } else {
      for (let i = 0; i < rawPairs.length; i++) {
        const pair = asArr(rawPairs[i] as JsonValue);
        const pPath = "memory.disjoint_pairs[" + String(i) + "]";
        if (pair === null || pair.length !== 2) {
          errors.push({ path: pPath, message: "each disjoint pair must be a 2-element register array" });
          continue;
        }
        const a = asString(pair[0] as JsonValue);
        const b = asString(pair[1] as JsonValue);
        if (a === null || b === null || ptrParamRegs.indexOf(a) < 0 || ptrParamRegs.indexOf(b) < 0) {
          errors.push({ path: pPath, message: "disjoint_pairs must reference declared pointer parameter registers" });
          continue;
        }
        if (a === b) {
          errors.push({ path: pPath, message: "disjoint pair cannot reference the same register twice" });
          continue;
        }
        disjointPairs.push([a, b]);
      }
    }

    const rawWritesOnly = asBool(objGet(memObj, "writes_only_declared_params"));
    if (rawWritesOnly === null) {
      errors.push({ path: "memory.writes_only_declared_params", message: "must be a boolean" });
    } else {
      writesOnlyDeclared = rawWritesOnly;
      if (mode === "self_verified" && !rawWritesOnly) {
        errors.push({
          path: "memory.writes_only_declared_params",
          message: "self_verified routines must set writes_only_declared_params to true",
        });
      }
    }
  }

  // Termination section
  let termKind: TerminationKind = "straight_line";
  let maxIterations: SpanExpr | null = null;
  const termObj = asObj(objGet(root, "termination"));
  if (termObj === null) {
    errors.push({ path: "termination", message: "termination must be an object" });
  } else {
    checkAllowedKeys(termObj, ["kind", "max_iterations"], "termination", errors);
    const tk = asString(objGet(termObj, "kind"));
    if (tk === null || (TERMINATION_KINDS as readonly string[]).indexOf(tk) < 0) {
      errors.push({ path: "termination.kind", message: "unknown termination kind" });
    } else {
      termKind = tk as TerminationKind;
      if (termKind === "os_blocking" && !isSyscallClass(sideEffect)) {
        errors.push({
          path: "termination.kind",
          message: "os_blocking termination is only valid for syscall side_effect_class",
        });
      }
    }
    const rawMaxIter = objGet(termObj, "max_iterations");
    if (termKind === "bounded_loop" || termKind === "nested_bounded_loop") {
      if (rawMaxIter === null || rawMaxIter.kind === "null") {
        errors.push({ path: "termination.max_iterations", message: "loop termination requires a max_iterations expression" });
      } else {
        maxIterations = parseSpanExpr(rawMaxIter, "termination.max_iterations", intParamRegs, 0, errors);
      }
    } else if (rawMaxIter !== null && rawMaxIter.kind !== "null") {
      maxIterations = parseSpanExpr(rawMaxIter, "termination.max_iterations", intParamRegs, 0, errors);
    }
  }

  // Optional zerolang-contract-v2 status ABI and sans-I/O step contract
  let statusAbi: StatusAbiMode | undefined = undefined;
  let stepContract: StepContract | undefined = undefined;
  if (isV2) {
    const rawStatusAbi = objGet(root, "status_abi");
    if (rawStatusAbi !== null && rawStatusAbi.kind !== "null") {
      const sMode = asString(rawStatusAbi);
      if (sMode === null || (STATUS_ABI_MODES as readonly string[]).indexOf(sMode) < 0) {
        errors.push({
          path: "status_abi",
          message: 'status_abi must be one of "raw", "errno", or "library_status_v1"',
        });
      } else {
        statusAbi = sMode as StatusAbiMode;
        if (statusAbi === "library_status_v1") {
          const primary = returns.length > 0 ? returns[0]! : null;
          if (primary === null || primary.kind !== "int" || primary.width !== 64 || !primary.signed) {
            errors.push({
              path: "status_abi",
              message: "status_abi \"library_status_v1\" requires abi.returns[0] to be a signed 64-bit int",
            });
          } else {
            if (primary.min > LIBRARY_STATUS_MAX || primary.min < LIBRARY_STATUS_MIN) {
              errors.push({
                path: "abi.returns[0].min",
                message: `library_status_v1 return min must lie in [${LIBRARY_STATUS_MIN}, ${LIBRARY_STATUS_MAX}]`,
              });
            }
            if (typeof primary.max === "number" && primary.max < 0) {
              errors.push({
                path: "abi.returns[0].max",
                message: "library_status_v1 return max must allow STATUS_OK (0)",
              });
            }
          }
        } else if (statusAbi === "errno") {
          const primary = returns.length > 0 ? returns[0]! : null;
          if (primary === null || primary.kind !== "int" || primary.width !== 64 || !primary.signed) {
            errors.push({
              path: "status_abi",
              message: 'status_abi "errno" requires abi.returns[0] to be a signed 64-bit int',
            });
          } else if (primary.min < LINUX_ERRNO_MIN || primary.min > LINUX_ERRNO_MAX) {
            errors.push({
              path: "abi.returns[0].min",
              message: `errno return min must lie in [${LINUX_ERRNO_MIN}, ${LINUX_ERRNO_MAX}] (disjoint from library_status_v1)`,
            });
          }
        }
      }
    }

    const rawStep = objGet(root, "step_contract");
    if (rawStep !== null && rawStep.kind !== "null") {
      const stepObj = asObj(rawStep);
      if (stepObj === null) {
        errors.push({ path: "step_contract", message: "step_contract must be an object" });
      } else {
        checkAllowedKeys(
          stepObj,
          ["api_shape", "state_reg", "state_bytes", "state_align", "state_version"],
          "step_contract",
          errors,
        );
        const shapeRaw = asString(objGet(stepObj, "api_shape"));
        const stateReg = asString(objGet(stepObj, "state_reg"));
        const stateBytes = asSafeInt(objGet(stepObj, "state_bytes"));
        const stateAlign = asSafeInt(objGet(stepObj, "state_align"));
        const stateVersion = asSafeInt(objGet(stepObj, "state_version"));

        if (shapeRaw === null || (STEP_API_SHAPES as readonly string[]).indexOf(shapeRaw) < 0) {
          errors.push({
            path: "step_contract.api_shape",
            message: 'api_shape must be one of "sans_io_step", "stateful_init", or "stateful_finish"',
          });
        }
        if (stateAlign !== 8 && stateAlign !== 16) {
          errors.push({ path: "step_contract.state_align", message: "state_align must be 8 or 16" });
        }
        if (
          stateBytes === null ||
          stateBytes < STEP_STATE_MIN_BYTES ||
          stateBytes > STEP_STATE_MAX_BYTES ||
          (stateAlign === 8 || stateAlign === 16 ? stateBytes % stateAlign !== 0 : stateBytes % 8 !== 0)
        ) {
          errors.push({
            path: "step_contract.state_bytes",
            message: `state_bytes must be a multiple of state_align in [${STEP_STATE_MIN_BYTES}, ${STEP_STATE_MAX_BYTES}]`,
          });
        }
        if (stateVersion === null || stateVersion < 1 || stateVersion > STEP_STATE_MAX_VERSION) {
          errors.push({
            path: "step_contract.state_version",
            message: `state_version must be an integer in [1, ${STEP_STATE_MAX_VERSION}]`,
          });
        }
        if (sideEffect === "pure") {
          errors.push({
            path: "step_contract",
            message: 'step_contract requires a writable side_effect_class ("mem_write" or "stateful_arena"), not "pure"',
          });
        }
        if (termKind === "os_blocking") {
          errors.push({
            path: "step_contract",
            message: 'step_contract cannot be combined with "os_blocking" termination',
          });
        }
        if (stateReg === null || stateReg.length === 0) {
          errors.push({ path: "step_contract.state_reg", message: "state_reg must be a non-empty register name" });
        } else {
          let stateParam: PtrParam | StructPtrParam | null = null;
          for (let pi = 0; pi < params.length; pi++) {
            const p = params[pi]!;
            if (p.reg === stateReg && (p.kind === "ptr" || p.kind === "struct_ptr")) {
              stateParam = p;
              break;
            }
          }
          if (stateParam === null) {
            errors.push({
              path: "step_contract.state_reg",
              message: "state_reg must reference a declared pointer parameter in abi.params",
            });
          } else {
            if (stateParam.access !== "readwrite") {
              errors.push({
                path: "step_contract.state_reg",
                message: 'state_reg parameter must have access "readwrite"',
              });
            }
            if (stateParam.nullable) {
              errors.push({
                path: "step_contract.state_reg",
                message: "state_reg parameter must be non-nullable",
              });
            }
            if (stateAlign !== null && stateParam.align < stateAlign) {
              errors.push({
                path: "step_contract.state_align",
                message: "state_reg parameter align must be >= step_contract.state_align",
              });
            }
            if (stateBytes !== null) {
              if (stateParam.span_bytes.op !== "const" || stateParam.span_bytes.value < stateBytes) {
                errors.push({
                  path: "step_contract.state_bytes",
                  message: "state_reg pointer parameter must declare a constant span_bytes >= step_contract.state_bytes",
                });
              }
            }
          }
        }
        if (
          shapeRaw !== null &&
          (STEP_API_SHAPES as readonly string[]).indexOf(shapeRaw) >= 0 &&
          stateReg !== null &&
          stateBytes !== null &&
          (stateAlign === 8 || stateAlign === 16) &&
          stateVersion !== null
        ) {
          stepContract = {
            api_shape: shapeRaw as StepApiShape,
            state_reg: stateReg,
            state_bytes: stateBytes,
            state_align: stateAlign,
            state_version: stateVersion,
          };
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const out: RoutineContract = {
    schema,
    id: id as string,
    version: version as string,
    target: arch.id,
    isa_profile: isaProfile as string,
    verification_mode: mode as VerificationMode,
    code_sha256: codeSha as string,
    code_bytes: codeBytes as number,
    rodata,
    allowed_entry_offsets: entryOffsets,
    abi: {
      params,
      returns,
      clobbers,
      preserves,
      stack_bytes: stackBytes,
      stack_align: stackAlign,
      ...(recursion !== undefined ? { recursion } : {}),
    },
    memory: {
      side_effect_class: sideEffect,
      disjoint_pairs: disjointPairs,
      writes_only_declared_params: writesOnlyDeclared,
    },
    termination: {
      kind: termKind,
      max_iterations: maxIterations,
    },
  };
  if (statusAbi !== undefined) {
    out.status_abi = statusAbi;
  }
  if (stepContract !== undefined) {
    out.step_contract = stepContract;
  }
  return { ok: true, value: out };
}

const ANATOMY_ARCH_DIRS: readonly string[] = ["x86_64", "aarch64", "wasm32", "wasm64"];
const ANATOMY_SPECS_ARCH_DIRS: readonly string[] = ["x86_64", "aarch64", "arm64", "wasm32", "wasm64"];
const ANATOMY_FILE_RE = /^[a-z0-9][a-z0-9._-]*$/;

function isSafeAnatomySegment(seg: string): boolean {
  return seg.length > 0 && seg.length <= 128 && seg !== "." && seg !== ".." && ANATOMY_FILE_RE.test(seg);
}

/**
 * Approved relative paths for `zerolang-manifest-v2` catalog items and whole programs:
 *   - `intent.md`, `spec.json`, `contract.json`
 *   - `specs/<name>.spec.json` or `specs/(x86_64|aarch64|arm64|wasm32|wasm64)/<name>.spec.json`
 *   - `contracts/<name>.json`
 *   - `src/(x86_64|aarch64|wasm32)/<name>.(hex|bin|rodata.bin)`
 *   - `proof/(x86_64|aarch64|wasm32)/<name>.proof.json` or `proof/<arch>/proof.json`
 *   - `tests/public.json`, `tests/<name>.cases.json`
 *   - `data/<name>` (for `kind: "data"`)
 *   - plus legacy v1 `<arch>/*` paths for migrated bundles.
 */
export function isAllowedV2AnatomyRelPath(path: string, arch: ArchDescriptor): boolean {
  if (path.length === 0 || path.startsWith("/") || path.indexOf("..") >= 0 || path.indexOf("\\") >= 0) {
    return false;
  }
  if (isAllowedBundleRelPath(path, arch)) return true;
  if (
    path === "intent.md" ||
    path === "spec.json" ||
    path === "contract.json" ||
    path === "code.hex" ||
    path === "rodata.hex" ||
    path === "convention.md" ||
    path === "proof-card.md" ||
    path === "proof.json" ||
    path === "deps.json" ||
    path === "project.json" ||
    path === "closure.json" ||
    path === "data-pack.json" ||
    path === "tests/public.json"
  ) {
    return true;
  }
  const parts = path.split("/");
  if (parts.length === 2) {
    const dir = parts[0] as string;
    const file = parts[1] as string;
    if (!isSafeAnatomySegment(file)) return false;
    if (dir === "contracts" && file.endsWith(".json")) return true;
    if (dir === "specs" && file.endsWith(".spec.json")) return true;
    if (
      dir === "tests" &&
      (file === "public.json" ||
        file.endsWith(".cases.json") ||
        (file.endsWith(".test.ts") && file.length > ".test.ts".length) ||
        (file.endsWith(".test.mjs") && file.length > ".test.mjs".length) ||
        (file.startsWith("test_") && file.endsWith(".py") && file.length > "test_.py".length) ||
        (file.endsWith("_test.py") && file.length > "_test.py".length))
    ) {
      return true;
    }
    if (dir === "data") return true;
    if (ANATOMY_ARCH_DIRS.indexOf(dir) >= 0 && (file === "proof.json" || file === "convention.md" || file === "proof-card.md")) return true;
    return false;
  }
  if (parts.length === 3) {
    const dir = parts[0] as string;
    const sub = parts[1] as string;
    const file = parts[2] as string;
    if (!isSafeAnatomySegment(file)) return false;
    if (dir === "specs" && ANATOMY_SPECS_ARCH_DIRS.indexOf(sub) >= 0 && file.endsWith(".spec.json") && file.length > ".spec.json".length) {
      return true;
    }
    if (ANATOMY_ARCH_DIRS.indexOf(sub) < 0) return false;
    if (dir === "src" && (file.endsWith(".hex") || file.endsWith(".bin") || file.endsWith(".wasm") || file.endsWith(".spec.json"))) {
      return true;
    }
    if (dir === "proof" && (file === "proof.json" || (file.endsWith(".proof.json") && file.length > ".proof.json".length))) {
      return true;
    }
    return false;
  }
  return false;
}

function isAllowedBundleRelPath(path: string, arch: ArchDescriptor): boolean {
  if (path.length === 0 || path.startsWith("/") || path.indexOf("..") >= 0 || path.indexOf("\\") >= 0) {
    return false;
  }
  if (
    path === "code.hex" ||
    path === "rodata.hex" ||
    path === "convention.md" ||
    path === "proof-card.md" ||
    path === "proof.json"
  ) {
    return true;
  }
  const required = requiredBundleFilesFor(arch);
  const optional = optionalBundleFilesFor(arch);
  return required.indexOf(path) >= 0 || optional.indexOf(path) >= 0;
}

export function validateManifest(
  raw: JsonValue,
  arch: ArchDescriptor = DEFAULT_ARCH,
): ValidationResult<BundleManifest> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "manifest must be a JSON object" }] };
  }

  const schemaRaw = asString(objGet(root, "schema"));
  const isV2 = schemaRaw === MANIFEST_SCHEMA_V2;
  if (schemaRaw !== MANIFEST_SCHEMA && schemaRaw !== MANIFEST_SCHEMA_V2) {
    errors.push({ path: "schema", message: `schema must be "${MANIFEST_SCHEMA}" or "${MANIFEST_SCHEMA_V2}"` });
  }
  checkAllowedKeys(
    root,
    isV2
      ? ["schema", "kind", "id", "version", "files", "bundle_digest", "tests_digest"]
      : ["schema", "id", "version", "files", "bundle_digest", "tests_digest"],
    "",
    errors,
  );

  let kind: CatalogItemKind = "routine";
  if (isV2) {
    const kindRaw = asString(objGet(root, "kind"));
    if (kindRaw === null || CATALOG_ITEM_KINDS.indexOf(kindRaw as CatalogItemKind) < 0) {
      errors.push({ path: "kind", message: 'kind must be one of "routine", "set", "data", or "program"' });
    } else {
      kind = kindRaw as CatalogItemKind;
    }
  }

  const id = asString(objGet(root, "id"));
  const validId = id !== null && (isV2 && kind === "program" ? /^[a-z0-9][a-z0-9_-]*(\/[a-z0-9][a-z0-9_-]*)?$/.test(id) : ROUTINE_ID_RE.test(id));
  if (!validId) {
    errors.push({
      path: "id",
      message: isV2 && kind === "program"
        ? "id must be a lowercase ASCII program name or <domain>/<name>"
        : "id must match <domain>/<name> (lowercase ASCII)",
    });
  }
  const version = asString(objGet(root, "version"));
  if (version === null || !SEMVER_RE.test(version)) {
    errors.push({ path: "version", message: "version must be strict semver X.Y.Z" });
  }
  const bundleDigest = asString(objGet(root, "bundle_digest"));
  if (bundleDigest === null || !SHA256_RE.test(bundleDigest)) {
    errors.push({ path: "bundle_digest", message: "bundle_digest must be sha256:<64 lowercase hex>" });
  }
  const testsDigestRaw = objGet(root, "tests_digest");
  const testsDigest = testsDigestRaw === null ? null : asString(testsDigestRaw);
  if (testsDigestRaw !== null && (testsDigest === null || !SHA256_RE.test(testsDigest))) {
    errors.push({ path: "tests_digest", message: "tests_digest must be sha256:<64 lowercase hex>" });
  }

  const requiredFiles = requiredBundleFilesFor(arch);
  const entries: ManifestFileEntry[] = [];
  const filesObj = asObj(objGet(root, "files"));
  if (filesObj === null) {
    errors.push({ path: "files", message: "files must be an object mapping relative paths to sha256 digests" });
  } else {
    const paths = filesObj.keys.slice().sort();
    for (const relPath of paths) {
      const okPath = isV2 ? isAllowedV2AnatomyRelPath(relPath, arch) : isAllowedBundleRelPath(relPath, arch);
      if (!okPath) {
        errors.push({ path: "files." + relPath, message: "unexpected or unsafe bundle file path" });
        continue;
      }
      const digest = asString(objGet(filesObj, relPath));
      if (digest === null || !SHA256_RE.test(digest)) {
        errors.push({ path: "files." + relPath, message: "digest must be sha256:<64 lowercase hex>" });
        continue;
      }
      entries.push({ path: relPath, sha256: digest });
    }
    if (!isV2) {
      for (const req of requiredFiles) {
        const flatAlt =
          req === arch.codeHexFile
            ? "code.hex"
            : req === arch.conventionMd
              ? "convention.md"
              : req === arch.proofCardMd
                ? "proof-card.md"
                : null;
        const hasReq = paths.indexOf(req) >= 0 || (flatAlt !== null && paths.indexOf(flatAlt) >= 0);
        if (!hasReq) {
          errors.push({ path: "files." + req, message: "required bundle file missing from manifest" });
        }
      }
    } else {
      if (paths.indexOf("intent.md") < 0) {
        errors.push({ path: "files.intent.md", message: "required anatomy file intent.md missing from manifest" });
      }
      if (kind === "routine") {
        const hasContract = paths.indexOf("contract.json") >= 0 || paths.some((p) => p.startsWith("contracts/"));
        const hasCode = paths.some((p) => p.startsWith("src/") && (p.endsWith(".hex") || p.endsWith(".bin"))) || paths.indexOf(arch.codeBinFile) >= 0;
        if (!hasContract) {
          errors.push({ path: "files.contracts", message: "routine manifest requires contract.json or contracts/<name>.json" });
        }
        if (!hasCode) {
          errors.push({ path: "files.src", message: "routine manifest requires at least one source file under src/<arch>/ or <arch>/code.bin" });
        }
      } else if (kind === "program" || kind === "set") {
        const hasSrc = paths.some((p) => p.startsWith("src/") && p.endsWith(".hex"));
        if (!hasSrc) {
          errors.push({ path: "files.src", message: `${kind} manifest requires at least one .hex file under src/<arch>/` });
        }
      } else if (kind === "data") {
        const hasData = paths.some((p) => p.startsWith("data/") || p.startsWith("src/"));
        if (!hasData) {
          errors.push({ path: "files.data", message: "data manifest requires at least one file under data/ or src/" });
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      schema: isV2 ? MANIFEST_SCHEMA_V2 : MANIFEST_SCHEMA,
      kind,
      id: id as string,
      version: version as string,
      files: entries,
      bundle_digest: bundleDigest as string,
      tests_digest: testsDigest,
    },
  };
}

export type V3ArchManifestEntry = {
  readonly archKey: string;
  readonly manifest: BundleManifest;
  readonly contractRaw: JsonObject;
  readonly depsRaw: JsonObject | null;
  readonly proofNotes: string | null;
};

/** Returns sorted architecture keys when `raw` is a `zerolang-manifest-v3` object, else `null`. */
export function listV3ManifestArches(raw: JsonValue): string[] | null {
  const root = asObj(raw);
  if (root === null) return null;
  if (asString(objGet(root, "schema")) !== MANIFEST_SCHEMA_V3) return null;
  const arches = asObj(objGet(root, "arches"));
  if (arches === null) return [];
  return arches.keys.slice().sort();
}

/** Allowed file paths inside a `zerolang-manifest-v3` bundle (relative to the bundle root). */
export function isAllowedV3RelPath(relPath: string, archKey: string): boolean {
  if (
    relPath.length === 0 ||
    relPath.startsWith("/") ||
    relPath.indexOf("..") >= 0 ||
    relPath.indexOf("\\") >= 0
  ) {
    return false;
  }
  if (
    relPath === "intent.md" ||
    relPath === "spec.json" ||
    relPath === "tests/public.json" ||
    relPath === `${archKey}/code.hex` ||
    relPath === `${archKey}/rodata.hex` ||
    relPath === `${archKey}/proof.json` ||
    relPath === `${archKey}/tests/public.json` ||
    relPath === `${archKey}/intent.md` ||
    relPath === `${archKey}/spec.json` ||
    relPath === `${archKey}/convention.md` ||
    relPath === `${archKey}/proof-card.md`
  ) {
    return true;
  }
  const parts = relPath.split("/");
  if (parts.length === 2) {
    const dir = parts[0] as string;
    const file = parts[1] as string;
    if (!isSafeAnatomySegment(file)) return false;
    if (dir === "specs" && file.endsWith(".spec.json")) return true;
    if (dir === "docs" && file.endsWith(".md")) return true;
    if (dir === "tests" && (file === "public.json" || file.endsWith(".cases.json"))) return true;
  }
  return false;
}

/**
 * Validates one architecture section (`arches[archKey]`) of a unified root `zerolang-manifest-v3`
 * manifest.json. Fails closed on unknown keys, invalid digests, missing code.hex, or missing contract.
 */
export function validateV3ArchManifest(
  raw: JsonValue,
  archKey: string,
): ValidationResult<V3ArchManifestEntry> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "manifest must be a JSON object" }] };
  }
  if (asString(objGet(root, "schema")) !== MANIFEST_SCHEMA_V3) {
    errors.push({ path: "schema", message: `schema must be "${MANIFEST_SCHEMA_V3}"` });
  }
  checkAllowedKeys(root, ["schema", "kind", "area", "name", "version", "arches"], "", errors);

  const kindRaw = asString(objGet(root, "kind"));
  let kind: CatalogItemKind = "routine";
  if (kindRaw === null || CATALOG_ITEM_KINDS.indexOf(kindRaw as CatalogItemKind) < 0) {
    errors.push({ path: "kind", message: 'kind must be one of "routine", "set", "data", or "program"' });
  } else {
    kind = kindRaw as CatalogItemKind;
  }

  const area = asString(objGet(root, "area"));
  if (area === null || !/^[a-z0-9][a-z0-9_-]*$/.test(area)) {
    errors.push({ path: "area", message: "area must be lowercase ASCII" });
  }
  const name = asString(objGet(root, "name"));
  if (name === null || !/^[a-z0-9][a-z0-9_-]*$/.test(name)) {
    errors.push({ path: "name", message: "name must be lowercase ASCII" });
  }
  const version = asString(objGet(root, "version"));
  if (version === null || !SEMVER_RE.test(version)) {
    errors.push({ path: "version", message: "version must be strict semver X.Y.Z" });
  }

  const archesObj = asObj(objGet(root, "arches"));
  if (archesObj === null || archesObj.keys.length === 0) {
    errors.push({ path: "arches", message: "arches must be a non-empty object" });
    return { ok: false, errors };
  }
  const archEntryObj = asObj(objGet(archesObj, archKey));
  if (archEntryObj === null) {
    errors.push({ path: "arches." + archKey, message: `architecture '${archKey}' missing from manifest.arches` });
    return { ok: false, errors };
  }
  checkAllowedKeys(
    archEntryObj,
    ["id", "contract", "deps", "proof_notes", "files", "bundle_digest", "tests_digest"],
    "arches." + archKey,
    errors,
  );

  const id = asString(objGet(archEntryObj, "id"));
  if (id === null || !ROUTINE_ID_RE.test(id)) {
    errors.push({ path: `arches.${archKey}.id`, message: "id must match <domain>/<name> (lowercase ASCII)" });
  }
  const contractRaw = asObj(objGet(archEntryObj, "contract"));
  if (contractRaw === null) {
    errors.push({ path: `arches.${archKey}.contract`, message: "contract must be a JSON object" });
  }
  const depsVal = objGet(archEntryObj, "deps");
  const depsRaw = depsVal === null ? null : asObj(depsVal);
  if (depsVal !== null && depsRaw === null) {
    errors.push({ path: `arches.${archKey}.deps`, message: "deps must be a zerolang-deps-v1 object" });
  }
  const proofNotesVal = objGet(archEntryObj, "proof_notes");
  const proofNotes = proofNotesVal === null ? null : asString(proofNotesVal);
  if (proofNotesVal !== null && proofNotes === null) {
    errors.push({ path: `arches.${archKey}.proof_notes`, message: "proof_notes must be a string" });
  }

  const bundleDigest = asString(objGet(archEntryObj, "bundle_digest"));
  if (bundleDigest === null || !SHA256_RE.test(bundleDigest)) {
    errors.push({ path: `arches.${archKey}.bundle_digest`, message: "bundle_digest must be sha256:<64 lowercase hex>" });
  }
  const testsDigestRaw = objGet(archEntryObj, "tests_digest");
  const testsDigest = testsDigestRaw === null ? null : asString(testsDigestRaw);
  if (testsDigestRaw !== null && (testsDigest === null || !SHA256_RE.test(testsDigest))) {
    errors.push({ path: `arches.${archKey}.tests_digest`, message: "tests_digest must be sha256:<64 lowercase hex>" });
  }

  const entries: ManifestFileEntry[] = [];
  const filesObj = asObj(objGet(archEntryObj, "files"));
  if (filesObj === null) {
    errors.push({ path: `arches.${archKey}.files`, message: "files must be an object mapping relative paths to sha256 digests" });
  } else {
    const paths = filesObj.keys.slice().sort();
    for (let i = 0; i < paths.length; i++) {
      const relPath = paths[i] as string;
      if (!isAllowedV3RelPath(relPath, archKey)) {
        errors.push({ path: `arches.${archKey}.files.${relPath}`, message: "unexpected or unsafe bundle file path" });
        continue;
      }
      const digest = asString(objGet(filesObj, relPath));
      if (digest === null || !SHA256_RE.test(digest)) {
        errors.push({ path: `arches.${archKey}.files.${relPath}`, message: "digest must be sha256:<64 lowercase hex>" });
        continue;
      }
      entries.push({ path: relPath, sha256: digest });
    }
    const archPrefix = `${archKey}/`;
    for (let i = 0; i < paths.length; i++) {
      const p = paths[i] as string;
      if (p.startsWith(archPrefix)) {
        const bare = p.slice(archPrefix.length);
        if (paths.indexOf(bare) >= 0) {
          errors.push({
            path: `arches.${archKey}.files.${p}`,
            message: `ambiguous manifest entry: cannot list both shared '${bare}' and arch-local '${p}'`,
          });
        }
      }
    }
    if (paths.indexOf(`${archKey}/code.hex`) < 0) {
      errors.push({
        path: `arches.${archKey}.files.${archKey}/code.hex`,
        message: `required code file ${archKey}/code.hex missing from manifest`,
      });
    }
    if (paths.indexOf("intent.md") < 0 && paths.indexOf(`${archKey}/intent.md`) < 0) {
      errors.push({
        path: `arches.${archKey}.files.intent.md`,
        message: "required intent.md missing from manifest",
      });
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      archKey,
      manifest: {
        schema: MANIFEST_SCHEMA_V3,
        kind,
        id: id as string,
        version: version as string,
        files: entries,
        bundle_digest: bundleDigest as string,
        tests_digest: testsDigest,
      },
      contractRaw: contractRaw as JsonObject,
      depsRaw,
      proofNotes,
    },
  };
}
