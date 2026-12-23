import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadProject, usedBytes, type Problem } from "../project/project.ts";
import { verifyLeaf } from "../verify/index.ts";
import { DARWIN_ARM64_PROFILE } from "../verify/isa-arm64.ts";
import { verifyMachOLayout } from "../verify/macho.ts";

const PROFILE = `(version 1)
(deny default)
(import "dyld-support.sb")
(allow process-exec (literal (param "APP")))
(allow file-read* file-map-executable (literal (param "APP")) (subpath "/usr/lib") (subpath "/System/Library"))
(allow sysctl-read)`;

type NativeRun = Problem | {
  ok: true; code: "exited"; target: "darwin-aarch64"; sandbox: "sandbox-exec";
  signature: "ad-hoc"; exit: number; stdout: string;
};

/** Only the pinned project snapshot can reach codesign. Never execute the working file. */
export function runMachO(dir: string, input: Uint8Array): NativeRun {
  const loaded = loadProject(dir);
  if (!loaded.ok) return loaded;
  const { app, file } = loaded.project;
  if (file.target !== "darwin-aarch64" || input.length > DARWIN_ARM64_PROFILE.maxInputBytes) {
    return { ok: false, code: "project-invalid", message: "expected a Darwin project and at most 4096 input bytes" };
  }
  const leaf = verifyLeaf(usedBytes(app, file.ranges[0]!), DARWIN_ARM64_PROFILE);
  if (!leaf.ok) return { ok: false, code: leaf.code, message: leaf.message };
  if (process.platform !== "darwin" || process.arch !== "arm64") {
    return { ok: false, code: "host-unavailable", message: "run-macho requires Apple Silicon macOS" };
  }
  let cwd = "";
  try {
    cwd = mkdtempSync("/private/tmp/zerolang-macho-");
    const path = join(cwd, "app");
    const image = Buffer.from(app);
    writeFileSync(path, image, { flag: "wx", mode: 0o700 });
    writeFileSync(join(cwd, "stdin"), input, { flag: "wx", mode: 0o600 });
    for (const args of [["--sign", "-", "--timestamp=none", path], ["--verify", "--strict", path]]) {
      const sign = spawnSync("/usr/bin/codesign", args, { cwd, env: {}, encoding: "utf8", timeout: 5000 });
      if (sign.error || sign.status !== 0) {
        return { ok: false, code: "host-unavailable", message: "ad-hoc signing or signature verification failed" };
      }
    }
    const signed = readFileSync(path);
    const layout = verifyMachOLayout(signed);
    if (!layout.ok || !layout.code_signature || layout.entry_offset !== 0x300 ||
        layout.text.offset !== 0x300 || layout.text.size !== 0x200 ||
        !image.subarray(0x300, 0x500).equals(signed.subarray(0x300, 0x500))) {
      return { ok: false, code: "macho-envelope", message: "signed image changed the verified code or layout" };
    }
    // scriptc accepts only text input. Redirect the private binary file with a fixed command.
    const launch = 'exec /usr/bin/sandbox-exec -D "APP=$1" -p "$2" "$1" < stdin';
    const run = spawnSync("/bin/sh", ["-c", launch, "zero", path, PROFILE], {
      cwd, env: {}, encoding: "utf8", timeout: 2000, killSignal: "SIGKILL", maxBuffer: 4096,
    });
    if (run.error || run.status !== 0 || !/^-?[0-9]+\n$/.test(run.stdout)) {
      return { ok: false, code: "macho-run", message: "sandbox launch failed or guest did not return a decimal line" };
    }
    return { ok: true, code: "exited", target: "darwin-aarch64", sandbox: "sandbox-exec", signature: "ad-hoc", exit: 0, stdout: run.stdout };
  } catch {
    return { ok: false, code: "host-unavailable", message: "cannot stage a private Mach-O image" };
  } finally {
    if (cwd) rmSync(cwd, { recursive: true, force: true });
  }
}
