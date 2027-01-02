/**
 * Canonical target, architecture subdirectory, and constant-time model lists shared
 * between CLI validators (`prove`, `hex-index`, `lint`, `fmt`, `offset`) and `zero mcp`.
 *
 * Lives under `src/arch/` (outside `src/experimental/`) so both stable tools and
 * experimental modules derive their accepted values from one source of truth without
 * breaking experimental isolation.
 */
import { SUPPORTED_ARCHS, type ArchId } from "./descriptor.ts";
import { WASM_TARGETS, type WasmTargetId } from "../wasm/types.ts";

/** Umbrella WebAssembly architecture names accepted by `--target` and `--arch`. */
export type WasmArchId = "wasm32" | "wasm64" | "wasm32-threads" | "wasm64-threads";
export const WASM_ARCHS: readonly WasmArchId[] = ["wasm32", "wasm64", "wasm32-threads", "wasm64-threads"];

/** Targets accepted by `zero prove --target` and normalized by `hex-index`. */
export type ProofTarget = ArchId | WasmArchId;
export const PROOF_TARGETS: readonly ProofTarget[] = [
  ...SUPPORTED_ARCHS,
  ...WASM_ARCHS,
];

/** Canonical architecture subdirectory names accepted by `zero prove --arch`. */
export type AnatomyArch = "x86_64" | "aarch64" | WasmArchId;
export const ANATOMY_ARCHS: readonly AnatomyArch[] = [
  "x86_64",
  "aarch64",
  ...WASM_ARCHS,
];

/** Constant-time latency models accepted by `zero prove --ct-model`. */
export type CtModelId =
  | "x86_64-doitm-v1"
  | "x86_64-doitm-v2"
  | "x86_64-no-mul-v1"
  | "aarch64-dit-v1"
  | "aarch64-dit-v2"
  | "wasm32-ct-v1"
  | "wasm32-ct-strict-v1"
  | "wasm64-ct-v1"
  | "wasm64-ct-strict-v1"
  | "wasm32-threads-ct-v1"
  | "wasm64-threads-ct-v1";

/** Constant-time latency models advertised in the MCP `zero_prove` schema. */
export const CT_MODEL_IDS: readonly CtModelId[] = [
  "x86_64-doitm-v1",
  "x86_64-no-mul-v1",
  "aarch64-dit-v1",
  "wasm32-ct-v1",
  "wasm32-ct-strict-v1",
  "wasm64-ct-v1",
  "wasm64-ct-strict-v1",
  "wasm32-threads-ct-v1",
  "wasm64-threads-ct-v1",
];

/** Full set of constant-time latency models accepted by `zero prove --ct-model`. */
export const PROVE_CT_MODEL_IDS: readonly CtModelId[] = [
  "x86_64-doitm-v1",
  "x86_64-doitm-v2",
  "x86_64-no-mul-v1",
  "aarch64-dit-v1",
  "aarch64-dit-v2",
  "wasm32-ct-v1",
  "wasm32-ct-strict-v1",
  "wasm64-ct-v1",
  "wasm64-ct-strict-v1",
  "wasm32-threads-ct-v1",
  "wasm64-threads-ct-v1",
];

/**
 * Canonical `--target` values advertised in MCP tool schemas (`zero mcp tools/list`),
 * preserving the Tier-1 AX surface until a Tier-2 live evaluation updates it (mirroring
 * `CT_MODEL_IDS` vs `PROVE_CT_MODEL_IDS`).
 */
export type CliTargetValue = ArchId | WasmArchId | WasmTargetId;

function buildCliTargetValues(includeExperimentalTargets: boolean): readonly CliTargetValue[] {
  const out: CliTargetValue[] = [];
  const seen = new Set<string>();
  const pushUnique = (v: CliTargetValue): void => {
    if (!includeExperimentalTargets && v === "wasm64-wasi") return;
    if (!seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  };
  for (let i = 0; i < SUPPORTED_ARCHS.length; i += 1) {
    pushUnique(SUPPORTED_ARCHS[i] as ArchId);
  }
  for (let i = 0; i < WASM_ARCHS.length; i += 1) {
    const arch = WASM_ARCHS[i] as WasmArchId;
    pushUnique(arch);
    const prefix = arch + "-";
    for (let j = 0; j < WASM_TARGETS.length; j += 1) {
      const target = WASM_TARGETS[j] as WasmTargetId;
      if (target.startsWith(prefix)) {
        pushUnique(target);
      }
    }
  }
  for (let j = 0; j < WASM_TARGETS.length; j += 1) {
    pushUnique(WASM_TARGETS[j] as WasmTargetId);
  }
  return out;
}

export const CLI_TARGET_VALUES: readonly CliTargetValue[] = buildCliTargetValues(false);

/** Full set of canonical `--target` values accepted by source-level CLI commands. */
export const ALL_CLI_TARGET_VALUES: readonly CliTargetValue[] = buildCliTargetValues(true);

/**
 * Concrete `--target` values advertised in MCP catalog tool schemas (`catalog search` and `catalog show`).
 * Excludes umbrella architecture aliases (`wasm32`, `wasm64`, `wasm32-threads`, `wasm64-threads`).
 */
export type CatalogTargetValue = ArchId | WasmTargetId;
function buildCatalogTargetValues(): readonly CatalogTargetValue[] {
  const out: CatalogTargetValue[] = [];
  for (let i = 0; i < SUPPORTED_ARCHS.length; i += 1) {
    out.push(SUPPORTED_ARCHS[i] as ArchId);
  }
  for (let i = 0; i < WASM_TARGETS.length; i += 1) {
    const target = WASM_TARGETS[i] as WasmTargetId;
    if (target !== "wasm64-wasi") {
      out.push(target);
    }
  }
  return out;
}

export const CATALOG_TARGET_VALUES: readonly CatalogTargetValue[] = buildCatalogTargetValues();

/** Type guard for `PROOF_TARGETS`. */
export function isProofTarget(value: string): value is ProofTarget {
  for (let i = 0; i < PROOF_TARGETS.length; i += 1) {
    if (PROOF_TARGETS[i] === value) {
      return true;
    }
  }
  return false;
}

/** Type guard for `PROVE_CT_MODEL_IDS`. */
export function isCtModelId(value: string): value is CtModelId {
  for (let i = 0; i < PROVE_CT_MODEL_IDS.length; i += 1) {
    if (PROVE_CT_MODEL_IDS[i] === value) {
      return true;
    }
  }
  return false;
}

/** Type guard for `ALL_CLI_TARGET_VALUES`. */
export function isCliTargetValue(value: string): value is CliTargetValue {
  for (let i = 0; i < ALL_CLI_TARGET_VALUES.length; i += 1) {
    if (ALL_CLI_TARGET_VALUES[i] === value) {
      return true;
    }
  }
  return false;
}
