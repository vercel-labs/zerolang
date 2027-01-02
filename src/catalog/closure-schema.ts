/**
 * Closed schema and fail-closed validator for fixed-slot callee closures
 * (`closure.json`, schema `zerolang-closure-v1`).
 */
import { archById, type ArchId } from "../arch/descriptor.ts";
import {
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  type JsonObject,
  type JsonValue,
} from "./json.ts";
import type { SchemaIssue, ValidationResult } from "./schema.ts";

export const CLOSURE_SCHEMA = "zerolang-closure-v1";
export const CLOSURE_FILENAME = "closure.json";
export const MAX_CLOSURE_BYTES = 262_144; // 256 KiB
export const MAX_CLOSURE_SLOT_CONTRACT_BYTES = MAX_CLOSURE_BYTES; // 256 KiB
export const MAX_CLOSURE_SLOT_HEX_BYTES = MAX_CLOSURE_BYTES * 4; // 1 MiB
export const MAX_CLOSURE_SLOTS = 64;
export const MAX_CLOSURE_EDGES = 256;
export const MAX_CANONICAL_USER_VA_END = 0x7fffffff_f000;

const CLOSURE_ID_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*$/;
const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const SLOT_ID_RE = /^[a-z][a-z0-9_]{0,63}$/;
const HEX_REL_RE = /^src\/(x86_64|aarch64)\/[a-z0-9][a-z0-9._-]*\.hex$/;
const CONTRACT_REL_RE = /^contracts\/[a-z0-9][a-z0-9._-]*\.json$/;

export type ClosureSlotSpec = {
  readonly slot_id: string;
  readonly offset: number;
  readonly capacity: number;
  readonly code_hex: string;
  readonly contract: string;
  readonly entry_offsets: readonly number[];
  readonly rodata_hex?: string;
  readonly rodata_va?: number;
};

export type ClosureEdgeSpec = {
  readonly from: string;
  readonly to: string;
};

export type ClosureManifest = {
  readonly schema: "zerolang-closure-v1";
  readonly id: string;
  readonly version: string;
  readonly target: ArchId;
  readonly base_va: number;
  readonly total_bytes: number;
  readonly slots: readonly ClosureSlotSpec[];
  readonly edges: readonly ClosureEdgeSpec[];
};

function checkAllowedClosureKeys(
  obj: JsonObject,
  allowed: readonly string[],
  path: string,
  errors: SchemaIssue[],
): void {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i]!;
    if (allowed.indexOf(k) < 0) {
      errors.push({
        path: path.length > 0 ? path + "." + k : k,
        message: "unexpected field " + k,
      });
    }
  }
}

/** Validates a `closure.json` (`zerolang-closure-v1`) JSON tree fail-closed, including slot disjointness and DAG acyclicity. */
export function validateClosureManifest(raw: JsonValue): ValidationResult<ClosureManifest> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "closure manifest must be a JSON object" }] };
  }
  checkAllowedClosureKeys(
    root,
    ["schema", "id", "version", "target", "base_va", "total_bytes", "slots", "edges"],
    "",
    errors,
  );

  const schema = asString(objGet(root, "schema"));
  if (schema !== CLOSURE_SCHEMA) {
    errors.push({ path: "schema", message: `schema must be "${CLOSURE_SCHEMA}"` });
  }
  const id = asString(objGet(root, "id"));
  if (id === null || !CLOSURE_ID_RE.test(id)) {
    errors.push({ path: "id", message: "id must match <domain>/<name> (lowercase ASCII)" });
  }
  const version = asString(objGet(root, "version"));
  if (version === null || !SEMVER_RE.test(version)) {
    errors.push({ path: "version", message: "version must be strict semver X.Y.Z" });
  }
  const targetRaw = asString(objGet(root, "target"));
  const arch = targetRaw !== null ? archById(targetRaw) : null;
  if (arch === null) {
    errors.push({ path: "target", message: 'target must be "linux-x86_64" or "linux-aarch64"' });
  }
  const baseVa = asSafeInt(objGet(root, "base_va"));
  if (baseVa === null || baseVa < 0x1000 || baseVa % 0x1000 !== 0 || baseVa > 0x7fffffff_0000) {
    errors.push({ path: "base_va", message: "base_va must be a 4096-byte-aligned address >= 0x1000" });
  }
  const totalBytes = asSafeInt(objGet(root, "total_bytes"));
  if (totalBytes === null || totalBytes < 16 || totalBytes > MAX_CLOSURE_BYTES || totalBytes % 16 !== 0) {
    errors.push({
      path: "total_bytes",
      message: `total_bytes must be a multiple of 16 in [16, ${String(MAX_CLOSURE_BYTES)}]`,
    });
  }
  if (baseVa !== null && totalBytes !== null && baseVa + totalBytes > MAX_CANONICAL_USER_VA_END) {
    errors.push({
      path: "base_va",
      message: "closure VA range [base_va, base_va + total_bytes) exceeds canonical user-space address ceiling",
    });
  }

  const rawSlots = asArr(objGet(root, "slots"));
  const slots: ClosureSlotSpec[] = [];
  const slotIds = new Set<string>();
  if (rawSlots === null || rawSlots.length === 0) {
    errors.push({ path: "slots", message: "slots must be a non-empty array" });
  } else if (rawSlots.length > MAX_CLOSURE_SLOTS) {
    errors.push({ path: "slots", message: `slots exceeds maximum of ${String(MAX_CLOSURE_SLOTS)}` });
  } else {
    const expectedArchDir = arch !== null && arch.id === "linux-aarch64" ? "aarch64" : "x86_64";
    for (let i = 0; i < rawSlots.length; i++) {
      const p = `slots[${String(i)}]`;
      const item = asObj(rawSlots[i]!);
      if (item === null) {
        errors.push({ path: p, message: "slot must be an object" });
        continue;
      }
      checkAllowedClosureKeys(
        item,
        ["slot_id", "offset", "capacity", "code_hex", "contract", "entry_offsets", "rodata_hex", "rodata_va"],
        p,
        errors,
      );
      const slotId = asString(objGet(item, "slot_id"));
      const offset = asSafeInt(objGet(item, "offset"));
      const capacity = asSafeInt(objGet(item, "capacity"));
      const codeHex = asString(objGet(item, "code_hex"));
      const contract = asString(objGet(item, "contract"));
      const rawEntries = asArr(objGet(item, "entry_offsets"));
      const rawRodataHex = objGet(item, "rodata_hex");
      const rawRodataVa = objGet(item, "rodata_va");
      let rodataHex: string | undefined = undefined;
      let rodataVa: number | undefined = undefined;

      if (slotId === null || !SLOT_ID_RE.test(slotId)) {
        errors.push({ path: p + ".slot_id", message: "slot_id must be a lowercase identifier (<= 64 chars)" });
      } else if (slotIds.has(slotId)) {
        errors.push({ path: p + ".slot_id", message: `duplicate slot_id ${slotId}` });
      } else {
        slotIds.add(slotId);
      }
      if (offset === null || offset < 0 || offset % 16 !== 0) {
        errors.push({ path: p + ".offset", message: "offset must be a non-negative multiple of 16" });
      }
      if (capacity === null || capacity < 16 || capacity % 16 !== 0) {
        errors.push({ path: p + ".capacity", message: "capacity must be a multiple of 16 >= 16" });
      }
      if (
        offset !== null &&
        capacity !== null &&
        totalBytes !== null &&
        offset + capacity > totalBytes
      ) {
        errors.push({ path: p, message: "slot [offset, offset + capacity) exceeds total_bytes" });
      }
      if (
        codeHex === null ||
        !HEX_REL_RE.test(codeHex) ||
        codeHex.indexOf("..") >= 0 ||
        (arch !== null && !codeHex.startsWith(`src/${expectedArchDir}/`))
      ) {
        errors.push({
          path: p + ".code_hex",
          message: `code_hex must be a safe path under src/${expectedArchDir}/ ending in .hex`,
        });
      }
      if (contract === null || !CONTRACT_REL_RE.test(contract) || contract.indexOf("..") >= 0) {
        errors.push({ path: p + ".contract", message: "contract must be a safe path under contracts/ ending in .json" });
      }
      const entryOffsets: number[] = [];
      if (rawEntries === null || rawEntries.length !== 1) {
        errors.push({
          path: p + ".entry_offsets",
          message: "entry_offsets must be [0] (alternate non-zero entry offsets are disallowed)",
        });
      } else {
        const eo = asSafeInt(rawEntries[0]!);
        if (eo !== 0) {
          errors.push({
            path: `${p}.entry_offsets[0]`,
            message: "entry_offsets must be [0] (alternate non-zero entry offsets are disallowed)",
          });
        } else {
          entryOffsets.push(0);
        }
      }
      if (rawRodataHex !== null && rawRodataHex.kind !== "null") {
        const rh = asString(rawRodataHex);
        if (
          rh === null ||
          !HEX_REL_RE.test(rh) ||
          rh.indexOf("..") >= 0 ||
          (arch !== null && !rh.startsWith(`src/${expectedArchDir}/`))
        ) {
          errors.push({
            path: p + ".rodata_hex",
            message: `rodata_hex must be a safe path under src/${expectedArchDir}/ ending in .hex`,
          });
        } else {
          rodataHex = rh;
        }
      }
      if (rawRodataVa !== null && rawRodataVa.kind !== "null") {
        const rv = asSafeInt(rawRodataVa);
        if (rv === null || rv < 0x1000 || rv >= MAX_CANONICAL_USER_VA_END) {
          errors.push({
            path: p + ".rodata_va",
            message: "rodata_va must be a canonical user-space address >= 0x1000",
          });
        } else if (rodataHex === undefined) {
          errors.push({
            path: p + ".rodata_va",
            message: "rodata_va requires rodata_hex",
          });
        } else {
          rodataVa = rv;
        }
      }
      if (
        slotId !== null &&
        offset !== null &&
        capacity !== null &&
        codeHex !== null &&
        contract !== null &&
        entryOffsets.length > 0
      ) {
        if (rodataHex !== undefined && rodataVa !== undefined) {
          slots.push({
            slot_id: slotId,
            offset,
            capacity,
            code_hex: codeHex,
            contract,
            entry_offsets: entryOffsets,
            rodata_hex: rodataHex,
            rodata_va: rodataVa,
          });
        } else if (rodataHex !== undefined) {
          slots.push({
            slot_id: slotId,
            offset,
            capacity,
            code_hex: codeHex,
            contract,
            entry_offsets: entryOffsets,
            rodata_hex: rodataHex,
          });
        } else {
          slots.push({ slot_id: slotId, offset, capacity, code_hex: codeHex, contract, entry_offsets: entryOffsets });
        }
      }
    }

    const sorted = slots.slice().sort((a, b) => a.offset - b.offset);
    for (let i = 1; i < sorted.length; i++) {
      const prev = sorted[i - 1]!;
      const cur = sorted[i]!;
      if (cur.offset < prev.offset + prev.capacity) {
        errors.push({
          path: "slots",
          message: `slots ${prev.slot_id} and ${cur.slot_id} overlap at offset ${String(cur.offset)}`,
        });
      }
    }
  }

  const rawEdges = asArr(objGet(root, "edges"));
  const edges: ClosureEdgeSpec[] = [];
  const adj = new Map<string, string[]>();
  if (rawEdges === null) {
    errors.push({ path: "edges", message: "edges must be an array" });
  } else if (rawEdges.length > MAX_CLOSURE_EDGES) {
    errors.push({ path: "edges", message: `edges exceeds maximum of ${String(MAX_CLOSURE_EDGES)}` });
  } else {
    const seenEdges = new Set<string>();
    let hasInvalidEdge = false;
    for (let i = 0; i < rawEdges.length; i++) {
      const p = `edges[${String(i)}]`;
      const item = asObj(rawEdges[i]!);
      if (item === null) {
        errors.push({ path: p, message: "edge must be an object" });
        hasInvalidEdge = true;
        continue;
      }
      checkAllowedClosureKeys(item, ["from", "to"], p, errors);
      const from = asString(objGet(item, "from"));
      const to = asString(objGet(item, "to"));
      const fromValid = from !== null && slotIds.has(from);
      const toValid = to !== null && slotIds.has(to);
      if (!fromValid) {
        errors.push({ path: p + ".from", message: "edge.from must name a declared slot_id" });
        hasInvalidEdge = true;
      }
      if (!toValid) {
        errors.push({ path: p + ".to", message: "edge.to must name a declared slot_id" });
        hasInvalidEdge = true;
      }
      if (fromValid && toValid && from !== null && to !== null) {
        if (from === to) {
          errors.push({ path: p, message: `self-loop edge on slot ${from} is forbidden` });
          hasInvalidEdge = true;
        } else {
          const ek = `${from}->${to}`;
          if (seenEdges.has(ek)) {
            errors.push({ path: p, message: `duplicate edge ${ek}` });
            hasInvalidEdge = true;
          } else {
            seenEdges.add(ek);
            edges.push({ from, to });
            let outs = adj.get(from);
            if (outs === undefined) {
              outs = [];
              adj.set(from, outs);
            }
            outs.push(to);
          }
        }
      }
    }

    if (errors.length === 0 && !hasInvalidEdge && edges.length > 0 && slots.length > 0) {
      // Iterative 3-color DFS capped by declared slot count (never recurses on untrusted edges).
      const maxNodes = slots.length;
      const color = new Map<string, number>();
      let cycleFound: string | null = null;
      let visitedNodes = 0;
      const stack: { node: string; nextIdx: number }[] = [];

      for (let si = 0; si < slots.length && cycleFound === null; si++) {
        const start = slots[si]!.slot_id;
        if ((color.get(start) ?? 0) !== 0) continue;
        color.set(start, 1);
        visitedNodes += 1;
        stack.push({ node: start, nextIdx: 0 });

        while (stack.length > 0 && cycleFound === null) {
          const frame = stack[stack.length - 1]!;
          const outs = adj.get(frame.node);
          if (outs !== undefined && frame.nextIdx < outs.length) {
            const v = outs[frame.nextIdx]!;
            frame.nextIdx += 1;
            const c = color.get(v) ?? 0;
            if (c === 1) {
              cycleFound = `${frame.node} -> ${v}`;
              break;
            }
            if (c === 0) {
              if (visitedNodes >= maxNodes || stack.length >= maxNodes) {
                cycleFound = `${frame.node} -> ${v}`;
                break;
              }
              color.set(v, 1);
              visitedNodes += 1;
              stack.push({ node: v, nextIdx: 0 });
            }
          } else {
            color.set(frame.node, 2);
            stack.pop();
          }
        }
      }
      if (cycleFound !== null) {
        errors.push({ path: "edges", message: `closure-cycle: cyclic call graph (${cycleFound})` });
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      schema: CLOSURE_SCHEMA,
      id: id as string,
      version: version as string,
      target: arch!.id,
      base_va: baseVa as number,
      total_bytes: totalBytes as number,
      slots,
      edges,
    },
  };
}
