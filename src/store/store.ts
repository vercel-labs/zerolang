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
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync,
  type Stats,
} from "node:fs";
import { join } from "node:path";

import { allCasesPassed, digestBytes, receiptAuthentic, type Receipt, type SealedReceipt } from "../receipt/receipt.ts";
import type { ProjectFile } from "../project/project.ts";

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

/**
 * The flags the pointer's temporary file is created with: write only, a name that must not
 * exist, and no link followed. `O_EXCL` refuses a name that is already there, so a link
 * planted at a temporary name is refused rather than opened, and `O_NOFOLLOW` keeps that
 * true on a filesystem that does not treat a symbolic link as an existing entry for `O_EXCL`.
 */
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const EXCLUSIVE_CREATE: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG;

function writePointer(dir: string, digest: string): void {
  const target = pointerPath(dir);
  // A fresh name under the pointer's directory, created exclusively: a rename is only
  // atomic within one filesystem, and a symbolic link planted at a fixed temporary name
  // would be followed. The rename replaces whatever entry sits at the pointer name.
  const temporary = join(dir, ".current-" + randomBytes(8).toString("hex") + ".tmp");
  const payload: CurrentPointer = { schema: CURRENT_SCHEMA, digest };
  const text = JSON.stringify(payload, null, 2) + "\n";
  const fd = openSync(temporary, EXCLUSIVE_CREATE, 0o600);
  try {
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
  try {
    renameSync(temporary, target);
  } catch (error) {
    try {
      unlinkSync(temporary);
    } catch {
      // Nothing was renamed, so the prior pointer is still in place.
    }
    throw error;
  }
}

/**
 * Replaces the project's range table by renaming a fresh file over `project.json`.
 *
 * A write that changes a range's used length has to leave the table and the revision it
 * published in agreement, so the table is swapped in one rename: a reader sees the whole
 * prior table or the whole new one. The rename replaces the entry itself, so a symbolic
 * link planted at the name is replaced rather than followed.
 */
export function writeProjectFile(dir: string, file: ProjectFile): StoreFailure | null {
  const temporary = join(dir, ".project-" + randomBytes(8).toString("hex") + ".tmp");
  try {
    writeFileSync(temporary, JSON.stringify(file, null, 2) + "\n", { flag: "wx" });
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  try {
    renameSync(temporary, join(dir, "project.json"));
  } catch (error) {
    try {
      unlinkSync(temporary);
    } catch {
      // Nothing was renamed, so the prior table is still in place.
    }
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  return null;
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
  // The store lives inside the project, and a project is untrusted input, so `revisions/`
  // must be a real directory: a link there would put every stored revision in a directory
  // the project does not own. A link planted inside a revision directory is refused by the
  // existence check below, because the directory it sits in then exists.
  const revisionsEntry = entryOrNull(revisionsDir(dir));
  if (revisionsEntry !== null && revisionsEntry.isSymbolicLink()) {
    return {
      ok: false,
      code: "project-symlink",
      message: `${revisionsDir(dir)} is a symbolic link; the store writes a revision only inside the project`,
    };
  }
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

/**
 * The components between the project root and the working image. The root itself is a
 * component too, so a project directory that is a link to somewhere else is refused
 * before anything is written through it.
 */
const APP_PATH_PARTS: readonly string[] = ["app"];

/** The entry at `path`, without following a link, or null when the path is not there. */
function entryOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

function linkProblem(path: string, last: boolean): StoreFailure | null {
  const entry = entryOrNull(path);
  if (entry === null) {
    return null;
  }
  if (entry.isSymbolicLink()) {
    return {
      ok: false,
      code: "app-symlink",
      message: `${path} is a symbolic link; a rollback writes the working image only inside the project`,
    };
  }
  if (last === false && entry.isDirectory() === false) {
    return { ok: false, code: "store-unavailable", message: `${path} is not a directory` };
  }
  return null;
}

/**
 * Refuses a working image that is, or is reached through, a symlink. A project is
 * untrusted input, so `app` and the directories above it inside the project must be
 * real entries; a link there would send the restored bytes to a file the project does
 * not own.
 */
export function workingImageProblem(dir: string): StoreFailure | null {
  const root = linkProblem(dir, false);
  if (root !== null) {
    return root;
  }
  let path = dir;
  for (let i = 0; i < APP_PATH_PARTS.length; i++) {
    path = join(path, APP_PATH_PARTS[i] as string);
    const problem = linkProblem(path, i === APP_PATH_PARTS.length - 1);
    if (problem !== null) {
      return problem;
    }
  }
  return null;
}

/**
 * True when `resolved` is outside the directory tree rooted at `root`.
 *
 * Both are absolute paths the host resolved. The comparison is made of whole components,
 * with the separator the platform uses and, on Windows, without regard to case: a Windows
 * path joins its components with `\`, and the drive letter or the case of a directory can
 * differ between two spellings of the same path. A prefix check written with `/` matches no
 * Windows path at all, so a path inside the project reads as one outside it.
 */
export function resolvesOutside(root: string, resolved: string, platform: string = process.platform): boolean {
  const separator = platform === "win32" ? "\\" : "/";
  const comparable = (path: string): string =>
    platform === "win32" ? path.replaceAll("/", "\\").toLowerCase() : path;
  const rootText = comparable(root);
  const resolvedText = comparable(resolved);
  if (resolvedText === rootText) {
    return false;
  }
  const prefix = rootText.endsWith(separator) ? rootText : rootText + separator;
  return resolvedText.startsWith(prefix) === false;
}

/**
 * Replaces one of the project's text files by renaming over its entry.
 *
 * `intent.md` and `tests/public.json` are written by the tool, and a project is untrusted
 * input, so the path is refused when it, or a directory on the way to it, is a symbolic
 * link: a link planted at either name would send the text to a file the project does not
 * own. The text goes to a fresh file in the parent directory and a rename swaps the entry,
 * so a link planted at the temporary name cannot redirect it either, and a reader sees the
 * whole prior text or the whole new one.
 */
export function writeProjectText(dir: string, parts: readonly string[], text: string): StoreFailure | null {
  const rootProblem = linkProblem(dir, false);
  if (rootProblem !== null) {
    return rootProblem;
  }
  const root = realpathSync(dir);
  let parent = dir;
  for (let i = 0; i < parts.length; i++) {
    const name = parts[i] as string;
    const path = join(parent, name);
    const entry = entryOrNull(path);
    const last = i === parts.length - 1;
    if (entry !== null && entry.isSymbolicLink()) {
      return {
        ok: false,
        code: "project-symlink",
        message: `${path} is a symbolic link; this tool writes the file only inside the project`,
      };
    }
    if (last === false) {
      if (entry === null) {
        return { ok: false, code: "project-missing", message: `${path} is not a directory` };
      }
      if (entry.isDirectory() === false) {
        return { ok: false, code: "project-missing", message: `${path} is not a directory` };
      }
      parent = path;
    }
  }
  // A directory that resolves outside the project would put the text somewhere the project
  // does not own, even when no single entry on the way is a link.
  const resolved = realpathSync(parent);
  if (resolvesOutside(root, resolved)) {
    return {
      ok: false,
      code: "project-symlink",
      message: `${parent} resolves outside the project directory`,
    };
  }
  const temporary = join(resolved, ".text-" + randomBytes(8).toString("hex") + ".tmp");
  try {
    writeFileSync(temporary, text, { flag: "wx", mode: 0o600 });
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  try {
    renameSync(temporary, join(resolved, parts[parts.length - 1] as string));
  } catch (error) {
    try {
      unlinkSync(temporary);
    } catch {
      // Nothing was renamed, so the prior text is still in place.
    }
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  return null;
}

/**
 * Replaces the working image by renaming over its entry. A rename swaps the entry
 * itself, so it cannot land on the target of a symlink; the bytes go to a fresh file
 * in the same directory first. `wx` creates that file rather than opening a name that
 * exists, so a link planted at the temporary name cannot redirect it either.
 */
function replaceWorkingImage(dir: string, bytes: Buffer): void {
  const temporary = join(dir, ".app-" + randomBytes(8).toString("hex") + ".tmp");
  writeFileSync(temporary, bytes, { flag: "wx", mode: 0o600 });
  try {
    renameSync(temporary, join(dir, "app"));
  } catch (error) {
    try {
      unlinkSync(temporary);
    } catch {
      // Nothing was renamed, so the old image is still in place.
    }
    throw error;
  }
}

/**
 * Replaces the project's working image. Every writer of `app` goes through here, so a
 * project that points `app`, or the directory above it, at another file is refused and
 * the write lands on the entry inside the project.
 */
export function writeWorkingImage(dir: string, app: readonly number[]): StoreFailure | null {
  const unsafe = workingImageProblem(dir);
  if (unsafe !== null) {
    return unsafe;
  }
  const buffer = Buffer.alloc(app.length);
  for (let i = 0; i < app.length; i++) {
    buffer[i] = app[i] as number;
  }
  try {
    replaceWorkingImage(dir, buffer);
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  return null;
}

type AuthenticatedChain = { ok: true; digests: string[] } | StoreFailure;

/**
 * Walks a revision's parent links back to the first revision, authenticating each
 * receipt with the evaluator's key and each image against the name it is stored under.
 * A snapshot placed in the store by an author hashes to its own name but carries no
 * receipt this evaluator signed, and no parent link into the project's history.
 */
function authenticatedChain(dir: string, start: string, key: string): AuthenticatedChain {
  const digests: string[] = [];
  const seen = new Set<string>();
  let cursor: string | null = start;
  while (cursor !== null) {
    if (seen.has(cursor)) {
      return { ok: false, code: "envelope-mismatch", message: `revision history repeats ${cursor}` };
    }
    seen.add(cursor);
    const loaded = loadRevision(dir, cursor);
    if (loaded.ok === false) {
      return loaded;
    }
    if (loaded.sealed.receipt.app_digest !== cursor) {
      return {
        ok: false,
        code: "envelope-mismatch",
        message: `revision ${cursor} carries a receipt for ${loaded.sealed.receipt.app_digest}`,
      };
    }
    if (receiptAuthentic(loaded.sealed, key) === false) {
      return {
        ok: false,
        code: "receipt-untrusted",
        message: `revision ${cursor} does not carry a receipt this evaluator signed`,
      };
    }
    digests.push(cursor);
    cursor = loaded.sealed.receipt.parent_digest;
  }
  if (digests.length === 0) {
    return { ok: false, code: "range-unknown", message: `no revision ${start} in this store` };
  }
  return { ok: true, digests };
}

export function rollback(
  dir: string,
  digest: string,
  expectedBase: string | null,
  key: string,
): CommitSuccess | StoreFailure {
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
  const unsafe = workingImageProblem(dir);
  if (unsafe !== null) {
    return unsafe;
  }
  const revision = loadRevision(dir, digest);
  if (revision.ok === false) {
    return revision;
  }

  // A snapshot is a rollback target only when it lies on the same authenticated line as
  // the pointer: the receipts of both the target and the pointer, back to the revision
  // they share, were signed by this evaluator, and one line contains the other. A
  // snapshot that only matches its own digest is not a revision this project published.
  const targetChain = authenticatedChain(dir, digest, key);
  if (targetChain.ok === false) {
    return targetChain;
  }
  if (current !== null) {
    const currentChain = authenticatedChain(dir, current, key);
    if (currentChain.ok === false) {
      return currentChain;
    }
    if (targetChain.digests.includes(current) === false && currentChain.digests.includes(digest) === false) {
      return { ok: false, code: "range-unknown", message: `revision ${digest} is not in this project's revision history` };
    }
  }

  // The project's working image moves with the pointer, or the two would disagree:
  // observe would report one revision while test and edit used another.
  const appPath = join(dir, "app");
  let previousApp: Buffer | null = null;
  try {
    if (entryOrNull(appPath) !== null) {
      previousApp = readFileSync(appPath);
    }
  } catch (error) {
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  const written = writeWorkingImage(dir, revision.app);
  if (written !== null) {
    return written;
  }

  try {
    writePointer(dir, digest);
  } catch (error) {
    if (previousApp !== null) {
      try {
        replaceWorkingImage(dir, previousApp);
      } catch {
        // The pointer never moved, so the store still points at the prior revision.
      }
    }
    return { ok: false, code: "store-unavailable", message: (error as Error).message };
  }
  return { ok: true, digest, replaced: current };
}
