/**
 * A zerolang project on disk: the artifacts, the ranges that bound an edit, and the
 * evaluator's key.
 *
 * The key is what makes a receipt the evaluator's own. It is created with the project
 * and never leaves it, so a receipt written by hand, copied from another project, or
 * edited afterwards fails authentication.
 */
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

import { digestBytes, digestText } from "../receipt/receipt.ts";

export type RangeSpec = {
  range_id: string;
  file_offset: number;
  capacity: number;
  /**
   * The number of bytes the range actually holds. It is fixed when the project is
   * created, because an edit replaces bytes in place. A byte with the value 0xCC is
   * ordinary data: only this number says where the program ends.
   */
  used_length: number;
  allowed_edges: number[];
};

export type ProjectFile = {
  schema: string;
  target: string;
  abi: string;
  ranges: RangeSpec[];
};

export type Project = {
  dir: string;
  file: ProjectFile;
  intent: string;
  tests: string;
  app: number[];
  key: string;
};

export type Problem = { ok: false; code: string; message: string };

/**
 * The largest image a v1 project may span, pinned envelope included. The bound
 * keeps `create` allocation proportional to a real program image instead of to
 * whatever offset a caller types: v1 images are a small envelope plus bounded
 * ranges, and 1 MiB sits far above any such profile.
 */
export const MAX_IMAGE_BYTES = 1024 * 1024;

export const PROJECT_SCHEMA = "zerolang-project-v1";

export function projectPath(dir: string): string {
  return join(dir, "project.json");
}

export function keyPath(dir: string): string {
  return join(dir, ".zerolang", "key");
}

export function readKey(dir: string): string | null {
  const path = keyPath(dir);
  if (!existsSync(path)) {
    return null;
  }
  try {
    return readFileSync(path, "utf8").trim();
  } catch {
    return null;
  }
}

export function writeKey(dir: string): string {
  mkdirSync(join(dir, ".zerolang"), { recursive: true });
  const key = randomBytes(32).toString("hex");
  writeFileSync(keyPath(dir), key + "\n", { mode: 0o600 });
  return key;
}

export function parseRanges(texts: readonly string[]): RangeSpec[] | Problem {
  const ranges: RangeSpec[] = [];
  for (const text of texts) {
    // id:offset:capacity[:edge,edge]
    const parts = text.split(":");
    if (parts.length < 3) {
      return { ok: false, code: "usage", message: `range needs id:offset:capacity, got ${text}` };
    }
    const range_id = parts[0] as string;
    const file_offset = Number(parts[1]);
    const capacity = Number(parts[2]);
    if (range_id.length === 0 || Number.isInteger(file_offset) === false || Number.isInteger(capacity) === false) {
      return { ok: false, code: "usage", message: `range needs id:offset:capacity, got ${text}` };
    }
    if (file_offset < 0 || capacity <= 0 || capacity > 128 || file_offset + capacity > MAX_IMAGE_BYTES) {
      return { ok: false, code: "capacity-overflow", message: `range ${range_id} has an impossible offset or capacity` };
    }
    const edges: number[] = [];
    if (parts.length > 3) {
      for (const piece of (parts[3] as string).split(",")) {
        if (piece.length === 0) {
          continue;
        }
        const edge = Number(piece);
        if (Number.isInteger(edge) === false || edge < 0 || edge >= capacity) {
          return { ok: false, code: "edge-out-of-range", message: `range ${range_id} has an impossible edge ${piece}` };
        }
        edges.push(edge);
      }
    }
    edges.sort((a, b) => a - b);
    ranges.push({ range_id, file_offset, capacity, used_length: capacity, allowed_edges: edges });
  }
  return ranges;
}

export function loadProject(dir: string): { ok: true; project: Project } | Problem {
  const file = projectPath(dir);
  if (!existsSync(file)) {
    return { ok: false, code: "project-missing", message: `${dir} does not hold a project` };
  }
  let parsed: ProjectFile;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8")) as ProjectFile;
  } catch (error) {
    return { ok: false, code: "project-invalid", message: (error as Error).message };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, code: "project-invalid", message: "project file is not an object" };
  }
  if (parsed.schema !== PROJECT_SCHEMA) {
    return { ok: false, code: "project-invalid", message: `unknown project schema ${parsed.schema}` };
  }
  if (Array.isArray(parsed.ranges) === false) {
    return { ok: false, code: "project-invalid", message: "project lists no ranges array" };
  }
  for (const range of parsed.ranges) {
    if (range === null || typeof range !== "object" || Array.isArray(range)) {
      return { ok: false, code: "project-invalid", message: "project lists a range that is not an object" };
    }
    if (typeof range.capacity !== "number" || Number.isInteger(range.capacity) === false || range.capacity <= 0) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no usable capacity` };
    }
    if (
      typeof range.file_offset !== "number" ||
      Number.isInteger(range.file_offset) === false ||
      range.file_offset < 0 ||
      range.file_offset + range.capacity > MAX_IMAGE_BYTES
    ) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no usable offset` };
    }
    if (
      typeof range.used_length !== "number" ||
      Number.isInteger(range.used_length) === false ||
      range.used_length < 0 ||
      range.used_length > range.capacity
    ) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no usable length` };
    }
  }
  let intent = "";
  let tests = "";
  try {
    intent = readFileSync(join(dir, "intent.md"), "utf8");
    tests = readFileSync(join(dir, "tests", "public.json"), "utf8");
  } catch (error) {
    return { ok: false, code: "project-invalid", message: (error as Error).message };
  }
  let app: number[] = [];
  const appPath = join(dir, "app");
  if (existsSync(appPath)) {
    let appSize = 0;
    try {
      appSize = statSync(appPath).size;
    } catch (error) {
      return { ok: false, code: "project-invalid", message: (error as Error).message };
    }
    if (appSize > MAX_IMAGE_BYTES) {
      return {
        ok: false,
        code: "project-invalid",
        message: `app is ${appSize} bytes; the v1 maximum image size is ${MAX_IMAGE_BYTES}`,
      };
    }
    const bytes = readFileSync(appPath);
    for (const byte of bytes) {
      app.push(byte);
    }
  }
  const key = readKey(dir);
  if (key === null) {
    return { ok: false, code: "key-missing", message: "this project has no evaluator key" };
  }
  return { ok: true, project: { dir, file: parsed, intent, tests, app, key } };
}

export function findRange(project: Project, rangeId: string): RangeSpec | null {
  for (const range of project.file.ranges) {
    if (range.range_id === rangeId) {
      return range;
    }
  }
  return null;
}

export function rangeBytes(app: readonly number[], range: RangeSpec): number[] {
  const out: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.capacity && i < app.length; i++) {
    out.push(app[i] as number);
  }
  return out;
}

/** The bytes a range holds, from its declared length. */
export function usedBytes(app: readonly number[], range: RangeSpec): number[] {
  const out: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.used_length && i < app.length; i++) {
    out.push(app[i] as number);
  }
  return out;
}

export function intentDigest(project: Project): string {
  return digestText(project.intent);
}

export function testsDigest(project: Project): string {
  return digestText(project.tests);
}

export function appDigest(project: Project): string {
  return digestBytes(project.app);
}
