/**
 * External single-executable proof-checker execution & supply-chain isolation gate
 * (`A2-12`, `A2-13`, `A2-14`, `FB2-12`).
 *
 * Security invariants:
 * - Cache MUST be disabled (`allowCache: false`) on certified proof paths (`A2-14`).
 * - All input paths are pre-checked with `lstatSync` to reject symlinks and non-regular
 *   files (FIFOs, sockets, devices, directories), opened with `O_RDONLY | O_NOFOLLOW |
 *   O_NONBLOCK`, and re-verified with `fstatSync` to confirm regular file + size cap.
 * - Checker binary and lockfile MUST match exact pinned SHA-256 digests, not be
 *   world-writable, and live OUTSIDE any producer-writable directory (`A2-13`).
 * - VC and proof bytes are read once, hashed, and staged into a private `0o700` temp
 *   directory (`0o400` files) before spawning the checker so the checker executes on
 *   the exact hashed bytes (zero producer TOCTOU).
 * - Checker is spawned with `killSignal: "SIGKILL"`, bounded timeout, and a strict
 *   minimal environment allowlist (`LC_ALL=C`, empty `PATH`) — zero inherited env vars.
 * - Succeeds ONLY on exit status `0`, `signal === null`, empty stderr, and exact single
 *   stdout line matching `expectedStdoutToken` (default `"VERIFIED"`), rejecting stale,
 *   prefixed, or partial output (`A2-12`).
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { spawnSync } from "node:child_process";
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
  realpathSync,
  rmSync,
  statSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 300_000;
const MAX_CHECKER_FILE_BYTES = 256 * 1024 * 1024;
const MAX_STAGED_INPUT_BYTES = 32 * 1024 * 1024;
const HASH_CHUNK_BYTES = 65_536;
const HOST_O_NOFOLLOW: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const HOST_O_NONBLOCK: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const HOST_O_DIRECTORY: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;

export type CertifiedCheckerSpec = {
  readonly checkerId: string;
  readonly binaryPath: string;
  readonly expectedBinarySha256: string;
  readonly basisFfiSha256: string;
  readonly lockfilePath: string;
  readonly expectedLockfileSha256: string;
  readonly producerWritableRoots: readonly string[];
  readonly allowCache: boolean;
  readonly stagingRoot?: string;
  readonly expectedStdoutToken?: string;
  readonly timeoutMs?: number;
};

export type ExternalCheckerResult =
  | {
      readonly ok: true;
      readonly checkerId: string;
      readonly binarySha256: string;
      readonly lockfileSha256: string;
      readonly basisFfiSha256: string;
      readonly vcSha256: string;
      readonly proofSha256: string;
      readonly stdoutToken: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "checker-cache-forbidden"
        | "checker-invalid-spec"
        | "checker-file-missing"
        | "checker-symlink-forbidden"
        | "checker-not-regular-file"
        | "checker-file-too-large"
        | "checker-world-writable"
        | "checker-inside-producer-root"
        | "checker-staging-inside-producer-root"
        | "checker-staging-dir-unsafe"
        | "checker-staging-tampered"
        | "checker-binary-digest-mismatch"
        | "checker-lockfile-digest-mismatch"
        | "checker-timeout"
        | "checker-spawn-failed"
        | "checker-nonzero-exit"
        | "checker-stderr-nonempty"
        | "checker-stdout-mismatch";
      readonly message: string;
    };

function readAndHashRegularNoFollow(
  path: string,
  opts: { readonly forbidWorldWritable: boolean; readonly maxBytes: number; readonly retainBytes: boolean },
):
  | { readonly ok: true; readonly sha256: string; readonly realPath: string; readonly bytes: Buffer | null }
  | {
      readonly ok: false;
      readonly code:
        | "checker-invalid-spec"
        | "checker-file-missing"
        | "checker-symlink-forbidden"
        | "checker-not-regular-file"
        | "checker-file-too-large"
        | "checker-world-writable";
      readonly message: string;
    } {
  if (path.length === 0 || path.includes("\0")) {
    return { ok: false, code: "checker-invalid-spec", message: "invalid empty or NUL-containing path" };
  }
  let lst;
  try {
    lst = lstatSync(path);
  } catch {
    return { ok: false, code: "checker-file-missing", message: `file not found: '${path}'` };
  }
  if (lst.isSymbolicLink()) {
    return {
      ok: false,
      code: "checker-symlink-forbidden",
      message: `path must not be a symbolic link: '${path}'`,
    };
  }
  if (!lst.isFile()) {
    return {
      ok: false,
      code: "checker-not-regular-file",
      message: `path must be a regular file (rejected FIFO/device/dir): '${path}'`,
    };
  }

  const flags = constants.O_RDONLY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK;
  let fd: number;
  try {
    fd = openSync(path, flags);
  } catch (err) {
    const code = (err as { code?: string }).code;
    if (code === "ELOOP" || code === "EMLINK") {
      return {
        ok: false,
        code: "checker-symlink-forbidden",
        message: `path must not be a symbolic link: '${path}'`,
      };
    }
    return { ok: false, code: "checker-file-missing", message: `file unreadable: '${path}'` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        code: "checker-not-regular-file",
        message: `opened descriptor is not a regular file: '${path}'`,
      };
    }
    if (st.size > opts.maxBytes) {
      return {
        ok: false,
        code: "checker-file-too-large",
        message: `file '${path}' (${String(st.size)} B) exceeds ${String(opts.maxBytes)} B cap`,
      };
    }
    if (opts.forbidWorldWritable && (st.mode & 0o002) !== 0) {
      return {
        ok: false,
        code: "checker-world-writable",
        message: `trusted file '${path}' must not be world-writable`,
      };
    }
    const h = createHash("sha256");
    const chunks: Buffer[] = [];
    const chunk = Buffer.alloc(HASH_CHUNK_BYTES);
    let total = 0;
    for (;;) {
      const n = readSync(fd, chunk, 0, HASH_CHUNK_BYTES, null);
      if (n <= 0) break;
      total += n;
      if (total > opts.maxBytes) {
        return {
          ok: false,
          code: "checker-file-too-large",
          message: `file '${path}' grew past ${String(opts.maxBytes)} B cap during read`,
        };
      }
      const slice = chunk.subarray(0, n);
      h.update(slice);
      if (opts.retainBytes) {
        chunks.push(Buffer.from(slice));
      }
    }
    const realPath = realpathSync(path);
    return {
      ok: true,
      sha256: "sha256:" + h.digest("hex"),
      realPath,
      bytes: opts.retainBytes ? Buffer.concat(chunks, total) : null,
    };
  } finally {
    closeSync(fd);
  }
}

function isInsideRoot(targetRealPath: string, rootPath: string): boolean {
  let rootReal: string;
  try {
    rootReal = realpathSync(rootPath);
  } catch {
    rootReal = resolve(rootPath);
  }
  const rel = relative(rootReal, targetRealPath);
  if (rel === "") return true;
  if (rel === ".." || rel.startsWith(".." + sep)) return false;
  return !rel.startsWith(sep);
}

function writeExclusiveNoFollow(path: string, data: Buffer): void {
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | HOST_O_NOFOLLOW;
  const fd = openSync(path, flags, 0o400);
  try {
    let offset = 0;
    while (offset < data.length) {
      const written = writeSync(fd, data, offset, data.length - offset);
      if (written <= 0) {
        throw new Error(`short write staging '${path}'`);
      }
      offset += written;
    }
  } finally {
    closeSync(fd);
  }
}

function validateStagingRoot(
  rawRoot: string,
  producerWritableRoots: readonly string[],
):
  | { readonly ok: true; readonly realRoot: string }
  | {
      readonly ok: false;
      readonly code:
        | "checker-invalid-spec"
        | "checker-staging-inside-producer-root"
        | "checker-staging-dir-unsafe";
      readonly message: string;
    } {
  if (rawRoot.trim().length === 0 || rawRoot.includes("\0")) {
    return { ok: false, code: "checker-invalid-spec", message: "staging root must be a non-empty NUL-free path" };
  }
  let realRoot: string;
  let st;
  try {
    realRoot = realpathSync(rawRoot);
    st = statSync(realRoot);
  } catch {
    return {
      ok: false,
      code: "checker-staging-dir-unsafe",
      message: `staging root does not exist or is unreadable: '${rawRoot}'`,
    };
  }
  if (!st.isDirectory()) {
    return {
      ok: false,
      code: "checker-staging-dir-unsafe",
      message: `staging root is not a directory: '${realRoot}'`,
    };
  }
  for (let i = 0; i < producerWritableRoots.length; i++) {
    const root = producerWritableRoots[i]!;
    if (isInsideRoot(realRoot, root) || isInsideRoot(resolve(rawRoot), root)) {
      return {
        ok: false,
        code: "checker-staging-inside-producer-root",
        message: `staging root '${realRoot}' resides inside producer-writable root '${root}'`,
      };
    }
  }
  const hasSticky = (st.mode & 0o1000) !== 0;
  const worldWritable = (st.mode & 0o002) !== 0;
  const groupWritable = (st.mode & 0o020) !== 0;
  const ownedBySelf = typeof process.getuid === "function" ? st.uid === process.getuid() : true;
  if (!hasSticky && (worldWritable || (groupWritable && !ownedBySelf))) {
    return {
      ok: false,
      code: "checker-staging-dir-unsafe",
      message: `staging root '${realRoot}' is writable by others without the sticky bit (mode=0o${(st.mode & 0o7777).toString(8)})`,
    };
  }
  return { ok: true, realRoot };
}

/**
 * Executes an external pinned proof-checker binary against immutable staged copies of
 * `(vcPath, proofPath)` under strict supply-chain isolation, `SIGKILL` timeout enforcement,
 * and exact stdout/exit binding.
 */
export function runExternalProofChecker(
  spec: CertifiedCheckerSpec,
  vcPath: string,
  proofPath: string,
): ExternalCheckerResult {
  if (spec.allowCache) {
    return {
      ok: false,
      code: "checker-cache-forbidden",
      message: "proof caching MUST be disabled on certified checker paths",
    };
  }
  if (
    spec.checkerId.trim().length === 0 ||
    spec.producerWritableRoots.length === 0 ||
    !SHA256_RE.test(spec.expectedBinarySha256) ||
    !SHA256_RE.test(spec.basisFfiSha256) ||
    !SHA256_RE.test(spec.expectedLockfileSha256)
  ) {
    return {
      ok: false,
      code: "checker-invalid-spec",
      message: "checkerId, non-empty producerWritableRoots, and pinned SHA-256 digests are required",
    };
  }
  for (let i = 0; i < spec.producerWritableRoots.length; i++) {
    const r = spec.producerWritableRoots[i]!;
    if (r.trim().length === 0 || r.includes("\0")) {
      return {
        ok: false,
        code: "checker-invalid-spec",
        message: "producerWritableRoots entries must be non-empty NUL-free paths",
      };
    }
  }
  const expectedToken = spec.expectedStdoutToken ?? "VERIFIED";
  if (expectedToken.length === 0 || /[\r\n]/.test(expectedToken)) {
    return {
      ok: false,
      code: "checker-invalid-spec",
      message: "expectedStdoutToken must be a non-empty single-line token",
    };
  }
  const timeoutMs = spec.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
    return {
      ok: false,
      code: "checker-invalid-spec",
      message: `invalid timeoutMs ${String(timeoutMs)} (must be 1..${String(MAX_TIMEOUT_MS)})`,
    };
  }

  const bin = readAndHashRegularNoFollow(spec.binaryPath, {
    forbidWorldWritable: true,
    maxBytes: MAX_CHECKER_FILE_BYTES,
    retainBytes: false,
  });
  if (!bin.ok) return bin;
  const lock = readAndHashRegularNoFollow(spec.lockfilePath, {
    forbidWorldWritable: true,
    maxBytes: MAX_CHECKER_FILE_BYTES,
    retainBytes: false,
  });
  if (!lock.ok) return lock;

  for (let i = 0; i < spec.producerWritableRoots.length; i++) {
    const root = spec.producerWritableRoots[i]!;
    if (isInsideRoot(bin.realPath, root) || isInsideRoot(resolve(spec.binaryPath), root)) {
      return {
        ok: false,
        code: "checker-inside-producer-root",
        message: `checker binary '${bin.realPath}' resides inside producer-writable root '${root}'`,
      };
    }
    if (isInsideRoot(lock.realPath, root) || isInsideRoot(resolve(spec.lockfilePath), root)) {
      return {
        ok: false,
        code: "checker-inside-producer-root",
        message: `checker lockfile '${lock.realPath}' resides inside producer-writable root '${root}'`,
      };
    }
  }

  if (bin.sha256 !== spec.expectedBinarySha256) {
    return {
      ok: false,
      code: "checker-binary-digest-mismatch",
      message: `checker binary SHA-256 mismatch: expected ${spec.expectedBinarySha256}, got ${bin.sha256}`,
    };
  }
  if (lock.sha256 !== spec.expectedLockfileSha256) {
    return {
      ok: false,
      code: "checker-lockfile-digest-mismatch",
      message: `lockfile SHA-256 mismatch: expected ${spec.expectedLockfileSha256}, got ${lock.sha256}`,
    };
  }

  const vc = readAndHashRegularNoFollow(vcPath, {
    forbidWorldWritable: false,
    maxBytes: MAX_STAGED_INPUT_BYTES,
    retainBytes: true,
  });
  if (!vc.ok) return vc;
  const proof = readAndHashRegularNoFollow(proofPath, {
    forbidWorldWritable: false,
    maxBytes: MAX_STAGED_INPUT_BYTES,
    retainBytes: true,
  });
  if (!proof.ok) return proof;

  const stagingCheck = validateStagingRoot(spec.stagingRoot ?? tmpdir(), spec.producerWritableRoots);
  if (!stagingCheck.ok) return stagingCheck;

  // Stage the exact hashed bytes into a private verifier-owned 0o700 directory under a
  // validated trusted staging root, holding an open directory descriptor, writing files
  // with O_CREAT|O_EXCL|O_NOFOLLOW, and re-verifying staged identity + digests post-run.
  const stageDir = mkdtempSync(join(stagingCheck.realRoot, "zerolang-checker-stage-"));
  let stageDirFd: number | null = null;
  try {
    chmodSync(stageDir, 0o700);
    stageDirFd = openSync(stageDir, constants.O_RDONLY | HOST_O_DIRECTORY | HOST_O_NOFOLLOW);
    const stageStat = fstatSync(stageDirFd);
    if (!stageStat.isDirectory() || (stageStat.mode & 0o077) !== 0) {
      return {
        ok: false,
        code: "checker-staging-dir-unsafe",
        message: "private staging directory failed permission/type verification",
      };
    }

    const stagedVcPath = join(stageDir, "vc.smt2");
    const stagedProofPath = join(stageDir, "proof.dat");
    writeExclusiveNoFollow(stagedVcPath, vc.bytes!);
    writeExclusiveNoFollow(stagedProofPath, proof.bytes!);

    const proc = spawnSync(bin.realPath, [stagedVcPath, stagedProofPath], {
      encoding: "utf8",
      shell: false,
      timeout: timeoutMs,
      killSignal: "SIGKILL",
      maxBuffer: 1024 * 1024,
      env: {
        LC_ALL: "C",
        PATH: "",
      },
    });

    // Confirm the staging dir and staged files were not swapped before or during execution.
    let postDirStat;
    try {
      postDirStat = lstatSync(stageDir);
    } catch {
      return {
        ok: false,
        code: "checker-staging-tampered",
        message: "staging directory disappeared or was replaced during execution",
      };
    }
    if (
      postDirStat.isSymbolicLink() ||
      postDirStat.dev !== stageStat.dev ||
      postDirStat.ino !== stageStat.ino
    ) {
      return {
        ok: false,
        code: "checker-staging-tampered",
        message: "staging directory identity changed during checker execution",
      };
    }
    const postVc = readAndHashRegularNoFollow(stagedVcPath, {
      forbidWorldWritable: false,
      maxBytes: MAX_STAGED_INPUT_BYTES,
      retainBytes: false,
    });
    const postProof = readAndHashRegularNoFollow(stagedProofPath, {
      forbidWorldWritable: false,
      maxBytes: MAX_STAGED_INPUT_BYTES,
      retainBytes: false,
    });
    if (!postVc.ok || !postProof.ok || postVc.sha256 !== vc.sha256 || postProof.sha256 !== proof.sha256) {
      return {
        ok: false,
        code: "checker-staging-tampered",
        message: "staged VC or proof bytes were altered during checker execution",
      };
    }

    if (proc.error !== undefined) {
      const errCode = (proc.error as { code?: string }).code;
      if (errCode === "ETIMEDOUT") {
        return {
          ok: false,
          code: "checker-timeout",
          message: `checker '${spec.checkerId}' timed out after ${String(timeoutMs)}ms (killed with SIGKILL)`,
        };
      }
      return {
        ok: false,
        code: "checker-spawn-failed",
        message: `failed to spawn checker '${spec.checkerId}': ${proc.error.message}`,
      };
    }
    if (proc.signal !== null || proc.status !== 0) {
      return {
        ok: false,
        code: "checker-nonzero-exit",
        message: `checker '${spec.checkerId}' exited with status=${String(proc.status)} signal=${String(proc.signal)}`,
      };
    }
    const stderr = proc.stderr ?? "";
    if (stderr.length > 0) {
      return {
        ok: false,
        code: "checker-stderr-nonempty",
        message: `checker '${spec.checkerId}' wrote unexpected stderr: ${stderr.slice(0, 200)}`,
      };
    }

    const stdout = proc.stdout ?? "";
    if (stdout !== `${expectedToken}\n` && stdout !== `${expectedToken}\r\n` && stdout !== expectedToken) {
      return {
        ok: false,
        code: "checker-stdout-mismatch",
        message: `checker stdout must equal exact single token '${expectedToken}', got ${JSON.stringify(stdout.slice(0, 120))}`,
      };
    }

    return {
      ok: true,
      checkerId: spec.checkerId,
      binarySha256: bin.sha256,
      lockfileSha256: lock.sha256,
      basisFfiSha256: spec.basisFfiSha256,
      vcSha256: vc.sha256,
      proofSha256: proof.sha256,
      stdoutToken: expectedToken,
    };
  } finally {
    if (stageDirFd !== null) {
      try {
        closeSync(stageDirFd);
      } catch {
        // ignore close error during cleanup
      }
    }
    rmSync(stageDir, { recursive: true, force: true });
  }
}
