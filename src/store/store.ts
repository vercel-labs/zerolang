/**
 * The revision store: immutable snapshots published through one atomic pointer.
 *
 *   revisions/<hex>/app            the accepted image, byte for byte
 *   revisions/<hex>/receipt.json   the sealed receipt that describes it
 *   current.json                   the pointer; replaced with a rename
 *
 * A commit checks the base pointer before it writes anything, writes the snapshot
 * before the pointer, and swaps the pointer with a rename, so a reader sees either the
 * prior revision or the new one and never a mixture.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { allCasesPassed, digestBytes, type Receipt, type SealedReceipt } from "../receipt/receipt.ts";

export type StoreFailure = { ok: false; code: string; message: string };

export type CurrentPointer = { schema: string; digest: string };

export const CURRENT_SCHEMA = "zerolang-current-v1";

function revisionsDir(dir: string): string {
  return join(dir, "revisions");
}

function pointerPath(dir: string): string {
  return join(dir, "current.json");
}

export function hexOf(digest: string): string {
  const prefix = "sha256:";
  return digest.startsWith(prefix) ? digest.slice(prefix.length) : digest;
}

export function openStore(dir: string): { ok: true; created: boolean } | StoreFailure {
  const revisions = revisionsDir(dir);
  if (existsSync(revisions)) {
    return { ok: true, created: false };
  }
  try {
    mkdirSync(revisions, { recursive: true });
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  return { ok: true, created: true };
}

export function readCurrent(dir: string): CurrentPointer | null {
  const path = pointerPath(dir);
  if (!existsSync(path)) {
    return null;
  }
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as CurrentPointer;
    if (typeof parsed.digest !== "string") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function currentDigest(dir: string): string | null {
  const pointer = readCurrent(dir);
  return pointer === null ? null : pointer.digest;
}

function writePointer(dir: string, digest: string): void {
  const target = pointerPath(dir);
  const temporary = target + ".tmp";
  const payload: CurrentPointer = { schema: CURRENT_SCHEMA, digest };
  writeFileSync(temporary, JSON.stringify(payload, null, 2) + "\n");
  renameSync(temporary, target);
}

export function listRevisions(dir: string): string[] {
  const revisions = revisionsDir(dir);
  if (!existsSync(revisions)) {
    return [];
  }
  const out: string[] = [];
  for (const entry of readdirSync(revisions)) {
    out.push("sha256:" + entry);
  }
  return out.sort();
}

export type CommitInput = {
  app: readonly number[];
  sealed: SealedReceipt;
  expectedBase: string | null;
  /** The criteria this image was accepted against, stored with it. */
  intent: string;
  tests: string;
};

export type CommitSuccess = { ok: true; digest: string; replaced: string | null };

export function commitRevision(dir: string, input: CommitInput): CommitSuccess | StoreFailure {
  const opened = openStore(dir);
  if (opened.ok === false) {
    return opened;
  }

  const current = currentDigest(dir);
  if (current !== input.expectedBase) {
    return {
      ok: false,
      code: "stale-base",
      message:
        "expected base " +
        (input.expectedBase === null ? "none" : input.expectedBase) +
        ", store is at " +
        (current === null ? "none" : current),
    };
  }

  const receipt: Receipt = input.sealed.receipt;
  const appDigest = digestBytes(input.app);
  if (receipt.app_digest !== appDigest) {
    return {
      ok: false,
      code: "envelope-mismatch",
      message: `the receipt describes ${receipt.app_digest}, the image hashes to ${appDigest}`,
    };
  }

  if (!allCasesPassed(receipt)) {
    return {
      ok: false,
      code: "hidden-vector-mismatch",
      message: "the receipt records a failing case, so the revision is not publishable",
    };
  }

  for (const range of receipt.ranges) {
    if (range.file_offset + range.capacity > input.app.length) {
      return {
        ok: false,
        code: "capacity-overflow",
        message: `range ${range.range_id} ends at ${range.file_offset + range.capacity}, past the ${input.app.length}-byte image`,
      };
    }
  }

  const snapshot = join(revisionsDir(dir), hexOf(appDigest));
  const receiptText = JSON.stringify(input.sealed, null, 2) + "\n";
  try {
    if (existsSync(snapshot)) {
      // A revision is immutable. Republishing the same image is fine only when the
      // stored receipt is byte-identical; anything else would rewrite history.
      const storedText = readFileSync(join(snapshot, "receipt.json"), "utf8");
      const storedApp = readFileSync(join(snapshot, "app"));
      const sameImage = digestBytes(Array.from(storedApp)) === appDigest;
      if (sameImage === false || storedText !== receiptText) {
        return {
          ok: false,
          code: "revision-exists",
          message: `revision ${appDigest} is already stored with a different receipt`,
        };
      }
    } else {
      mkdirSync(join(snapshot, "tests"), { recursive: true });
      const buffer = Buffer.alloc(input.app.length);
      for (let i = 0; i < input.app.length; i++) {
        buffer[i] = input.app[i] as number;
      }
      writeFileSync(join(snapshot, "app"), buffer);
      writeFileSync(join(snapshot, "receipt.json"), receiptText);
      writeFileSync(join(snapshot, "intent.md"), input.intent);
      writeFileSync(join(snapshot, "tests", "public.json"), input.tests);
    }
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }

  try {
    writePointer(dir, appDigest);
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }

  return { ok: true, digest: appDigest, replaced: current };
}

export type LoadedRevision = {
  ok: true;
  digest: string;
  app: number[];
  sealed: SealedReceipt;
  /**
   * The criteria the revision recorded, as they were when it was accepted. A revision
   * stored before the criteria were kept beside the image has neither file, and loads
   * with null instead of failing; callers fall back to the project's working files.
   */
  intent: string | null;
  tests: string | null;
};

/** A snapshot file's text, or null when the file is not there. */
function readTextIfPresent(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

export function loadRevision(dir: string, digest: string): LoadedRevision | StoreFailure {
  const snapshot = join(revisionsDir(dir), hexOf(digest));
  if (!existsSync(snapshot)) {
    return { ok: false, code: "range-unknown", message: `no revision ${digest} in this store` };
  }
  try {
    const appBytes = readFileSync(join(snapshot, "app"));
    const app: number[] = [];
    for (const byte of appBytes) {
      app.push(byte);
    }
    const sealed = JSON.parse(readFileSync(join(snapshot, "receipt.json"), "utf8")) as SealedReceipt;
    const intent = readTextIfPresent(join(snapshot, "intent.md"));
    const tests = readTextIfPresent(join(snapshot, "tests", "public.json"));
    const actual = digestBytes(app);
    if (actual !== digest) {
      return { ok: false, code: "envelope-mismatch", message: `revision ${digest} holds bytes that hash to ${actual}` };
    }
    return { ok: true, digest, app, sealed, intent, tests };
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
}

export function rollback(dir: string, digest: string, expectedBase: string | null): CommitSuccess | StoreFailure {
  const current = currentDigest(dir);
  if (current !== expectedBase) {
    return {
      ok: false,
      code: "stale-base",
      message:
        "expected base " +
        (expectedBase === null ? "none" : expectedBase) +
        ", store is at " +
        (current === null ? "none" : current),
    };
  }
  const revision = loadRevision(dir, digest);
  if (revision.ok === false) {
    return revision;
  }

  // The project's working image moves with the pointer, or the two would disagree:
  // observe would report one revision while test and edit used another.
  const appPath = join(dir, "app");
  let previousApp: Buffer | null = null;
  try {
    if (existsSync(appPath)) {
      previousApp = readFileSync(appPath);
    }
    const buffer = Buffer.alloc(revision.app.length);
    for (let i = 0; i < revision.app.length; i++) {
      buffer[i] = revision.app[i] as number;
    }
    writeFileSync(appPath, buffer);
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }

  try {
    writePointer(dir, digest);
  } catch (error) {
    if (previousApp !== null) {
      try {
        writeFileSync(appPath, previousApp);
      } catch {
        // The pointer never moved, so the store still points at the prior revision.
      }
    }
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  return { ok: true, digest, replaced: current };
}
