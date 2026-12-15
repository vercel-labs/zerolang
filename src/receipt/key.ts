/**
 * The evaluator's receipt key.
 *
 * A project is untrusted input: its files are written by whoever authors the program.
 * A key kept inside the project would therefore be one the author chose, and every
 * receipt that author signed would authenticate. So the key lives outside every
 * project, in the evaluator's own home, and a key file inside a project is ignored.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { randomBytes } from "node:crypto";

/** Names the evaluator's key file outright, for a host that keeps it somewhere else. */
export const KEY_PATH_ENV = "ZEROLANG_KEY_FILE";

/** Where the evaluator keeps its key: the named file, else `~/.zerolang/key`. */
export function evaluatorKeyPath(): string {
  const fromEnv = process.env[KEY_PATH_ENV];
  if (fromEnv !== undefined && fromEnv.length > 0) {
    return fromEnv;
  }
  return join(homedir(), ".zerolang", "key");
}

export type EvaluatorKey = { ok: true; key: string; path: string } | { ok: false; code: string; message: string };

function readKeyFile(path: string): string | null {
  if (existsSync(path) === false) {
    return null;
  }
  try {
    const text = readFileSync(path, "utf8").trim();
    return text.length === 0 ? null : text;
  } catch {
    return null;
  }
}

/** The evaluator's key, or null when the evaluator has not made one yet. */
export function readEvaluatorKey(): string | null {
  return readKeyFile(evaluatorKeyPath());
}

/**
 * The evaluator's key, created on first use in the evaluator's own directory with
 * 0600 permissions. It is never read from, or written to, a project directory.
 */
export function openEvaluatorKey(): EvaluatorKey {
  const path = evaluatorKeyPath();
  const existing = readKeyFile(path);
  if (existing !== null) {
    return { ok: true, key: existing, path };
  }
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const key = randomBytes(32).toString("hex");
    // "wx" keeps two evaluators from overwriting each other's key.
    writeFileSync(path, key + "\n", { mode: 0o600, flag: "wx" });
    chmodSync(path, 0o600);
    return { ok: true, key, path };
  } catch (error) {
    const raced = readKeyFile(path);
    if (raced !== null) {
      return { ok: true, key: raced, path };
    }
    return { ok: false, code: "key-unavailable", message: (error as Error).message };
  }
}
