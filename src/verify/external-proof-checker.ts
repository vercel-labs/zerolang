/**
 * External single-executable proof-checker execution & supply-chain isolation gate
 * (`A2-12`, `A2-13`, `A2-14`, `FB2-12`).
 *
 * Security invariants:
 * - Cache MUST be disabled (`allowCache: false`) on certified proof paths (`A2-14`).
 * - Checker binary and lockfile MUST exist as non-symlink regular files opened with
 *   `O_NOFOLLOW`, bounded in size, not world-writable, matching exact pinned SHA-256
 *   digests, and living OUTSIDE any producer-writable directory (`A2-13`).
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
import { closeSync, constants, fstatSync, openSync, readSync, realpathSync } from "node:fs";
import { relative, resolve, sep } from "node:path";

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 300_000;
const MAX_CHECKER_FILE_BYTES = 256 * 1024 * 1024;
const HASH_CHUNK_BYTES = 65_536;

export type CertifiedCheckerSpec = {
  readonly checkerId: string;
  readonly binaryPath: string;
  readonly expectedBinarySha256: string;
  readonly basisFfiSha256: string;
  readonly lockfilePath: string;
  readonly expectedLockfileSha256: string;
  readonly producerWritableRoots: readonly string[];
  readonly allowCache: boolean;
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
        | "checker-file-too-large"
        | "checker-world-writable"
        | "checker-inside-producer-root"
        | "checker-binary-digest-mismatch"
        | "checker-lockfile-digest-mismatch"
        | "checker-timeout"
        | "checker-spawn-failed"
        | "checker-nonzero-exit"
        | "checker-stderr-nonempty"
        | "checker-stdout-mismatch";
      readonly message: string;
    };

function sha256RegularNoFollow(
  path: string,
  forbidWorldWritable: boolean,
):
  | { readonly ok: true; readonly sha256: string; readonly realPath: string }
  | {
      readonly ok: false;
      readonly code:
        | "checker-invalid-spec"
        | "checker-file-missing"
        | "checker-symlink-forbidden"
        | "checker-file-too-large"
        | "checker-world-writable";
      readonly message: string;
    } {
  if (path.length === 0 || path.includes("\0")) {
    return { ok: false, code: "checker-invalid-spec", message: "invalid empty or NUL-containing path" };
  }
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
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
    return { ok: false, code: "checker-file-missing", message: `file not found or unreadable: '${path}'` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        code: "checker-symlink-forbidden",
        message: `path must be a regular file: '${path}'`,
      };
    }
    if (st.size > MAX_CHECKER_FILE_BYTES) {
      return {
        ok: false,
        code: "checker-file-too-large",
        message: `file '${path}' (${String(st.size)} B) exceeds ${String(MAX_CHECKER_FILE_BYTES)} B cap`,
      };
    }
    if (forbidWorldWritable && (st.mode & 0o002) !== 0) {
      return {
        ok: false,
        code: "checker-world-writable",
        message: `trusted file '${path}' must not be world-writable`,
      };
    }
    const h = createHash("sha256");
    const chunk = Buffer.alloc(HASH_CHUNK_BYTES);
    let total = 0;
    for (;;) {
      const n = readSync(fd, chunk, 0, HASH_CHUNK_BYTES, null);
      if (n <= 0) break;
      total += n;
      if (total > MAX_CHECKER_FILE_BYTES) {
        return {
          ok: false,
          code: "checker-file-too-large",
          message: `file '${path}' grew past ${String(MAX_CHECKER_FILE_BYTES)} B cap during read`,
        };
      }
      h.update(chunk.subarray(0, n));
    }
    const realPath = realpathSync(path);
    return { ok: true, sha256: "sha256:" + h.digest("hex"), realPath };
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

/**
 * Executes an external pinned proof-checker binary against `(vcPath, proofPath)`
 * under strict supply-chain isolation, `SIGKILL` timeout enforcement, and exact stdout/exit binding.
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

  const bin = sha256RegularNoFollow(spec.binaryPath, true);
  if (!bin.ok) return bin;
  const lock = sha256RegularNoFollow(spec.lockfilePath, true);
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

  const vc = sha256RegularNoFollow(vcPath, false);
  if (!vc.ok) return vc;
  const proof = sha256RegularNoFollow(proofPath, false);
  if (!proof.ok) return proof;

  const proc = spawnSync(bin.realPath, [vc.realPath, proof.realPath], {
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
}
