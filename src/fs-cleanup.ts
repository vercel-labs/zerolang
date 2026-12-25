/**
 * Retries recursive temporary-directory removal on transient filesystem lock errors
 * (`EPERM`, `EBUSY`, `ENOTEMPTY`) with bounded attempts and short exponential backoff.
 */
import { rmSync } from "node:fs";

const DEFAULT_MAX_RETRIES = 5;
const DEFAULT_BASE_DELAY_MS = 10;
const MAX_BACKOFF_SHIFT = 10;

export type RemoveDirRetryOptions = {
  maxRetries?: number;
  baseDelayMs?: number;
  remove?: (dirPath: string) => void;
  sleep?: (ms: number) => void;
};

/**
 * Returns true when an error message represents a transient directory-removal lock
 * (`EPERM`, `EBUSY`, or `ENOTEMPTY`).
 */
export function isTransientRemoveErrorMessage(msg: string): boolean {
  return (
    msg.indexOf("EPERM") >= 0 ||
    msg.indexOf("EBUSY") >= 0 ||
    msg.indexOf("ENOTEMPTY") >= 0
  );
}

/**
 * Returns true when an error represents a transient directory-removal lock
 * (`EPERM`, `EBUSY`, or `ENOTEMPTY`).
 */
export function isTransientRemoveError(error: unknown): boolean {
  const msg = error instanceof Error ? error.message : String(error);
  return isTransientRemoveErrorMessage(msg);
}

function defaultSleep(ms: number): void {
  if (ms <= 0) return;
  const deadline: number = Date.now() + ms;
  while (Date.now() < deadline) {
    // bounded backoff wait
  }
}

/**
 * Recursively removes a temporary directory with bounded retries and short backoff
 * on transient `EPERM`, `EBUSY`, or `ENOTEMPTY` errors.
 */
export function removeDirRecursiveWithRetry(
  dirPath: string,
  maxRetries: number = DEFAULT_MAX_RETRIES,
  baseDelayMs: number = DEFAULT_BASE_DELAY_MS,
): void {
  const limit: number = Math.max(0, Math.trunc(maxRetries));
  const baseMs: number = Math.max(0, Math.trunc(baseDelayMs));

  for (let attempt = 0; attempt <= limit; attempt++) {
    try {
      rmSync(dirPath, { recursive: true, force: true });
      return;
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      if (attempt >= limit || isTransientRemoveErrorMessage(msg) === false) {
        throw error;
      }
      const shift: number = attempt < MAX_BACKOFF_SHIFT ? attempt : MAX_BACKOFF_SHIFT;
      defaultSleep(baseMs * (1 << shift));
    }
  }
}

/**
 * Injectable variant for deterministic retry and backoff unit tests.
 */
export function removeDirRecursiveWithRetryCustom(
  dirPath: string,
  options: RemoveDirRetryOptions,
): void {
  const limit: number =
    options.maxRetries !== undefined ? Math.max(0, Math.trunc(options.maxRetries)) : DEFAULT_MAX_RETRIES;
  const baseMs: number =
    options.baseDelayMs !== undefined ? Math.max(0, Math.trunc(options.baseDelayMs)) : DEFAULT_BASE_DELAY_MS;
  const removeFn =
    options.remove !== undefined
      ? options.remove
      : (p: string): void => {
          rmSync(p, { recursive: true, force: true });
        };
  const sleepFn = options.sleep !== undefined ? options.sleep : defaultSleep;

  for (let attempt = 0; attempt <= limit; attempt++) {
    try {
      removeFn(dirPath);
      return;
    } catch (error) {
      if (attempt >= limit || isTransientRemoveError(error) === false) {
        throw error;
      }
      const shift: number = attempt < MAX_BACKOFF_SHIFT ? attempt : MAX_BACKOFF_SHIFT;
      sleepFn(baseMs * (1 << shift));
    }
  }
}
