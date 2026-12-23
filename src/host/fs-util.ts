/**
 * Cross-platform filesystem helpers shared by host, runner, coverage, and prover code.
 *
 * Uses only minimal `rmSync` options and erasable TypeScript so Node 24 and
 * `scriptc --strict` stay in exact agreement.
 */
import { rmSync } from "node:fs";

const WIN_RETRY_WINDOW_MS = 500;
const WIN_RETRY_PAUSE_MS = 25;
const WIN_RETRY_MAX_ATTEMPTS = 20;

/**
 * Removes a temporary directory, retrying transient `EPERM`, `EBUSY`, and `ENOTEMPTY`
 * errors on Windows where a just-exited child process (such as `wsl.exe`) can briefly
 * hold a handle to the directory.
 */
export function removeTempDir(dir: string): void {
  if (process.platform !== "win32") {
    rmSync(dir, { recursive: true, force: true });
    return;
  }
  const deadline: number = Date.now() + WIN_RETRY_WINDOW_MS;
  for (let attempt = 0; attempt < WIN_RETRY_MAX_ATTEMPTS; attempt += 1) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch (error) {
      const message: string = (error as Error).message;
      const retryable: boolean =
        message.indexOf("EPERM") >= 0 ||
        message.indexOf("EBUSY") >= 0 ||
        message.indexOf("ENOTEMPTY") >= 0;
      if (!retryable || attempt === WIN_RETRY_MAX_ATTEMPTS - 1 || Date.now() >= deadline) {
        throw error;
      }
      const pauseUntil: number = Date.now() + WIN_RETRY_PAUSE_MS;
      while (Date.now() < pauseUntil) {
        // Short spin wait avoids extra Node-only APIs under scriptc --strict.
      }
    }
  }
}
