/**
 * Build the Linux `guest-exec` isolation helper (`native/guest-exec.c`).
 *
 * `native/guest-exec.c` uses Linux kernel interfaces (namespaces, Landlock, seccomp-bpf,
 * and Linux `ptrace`), so it only compiles on Linux. On other platforms this script prints
 * a one-line note and exits 0 so `pnpm run build` still builds `dist/zero`.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT: string = fileURLToPath(new URL("..", import.meta.url));

export const GUEST_CLANG_ARGS: readonly string[] = [
  "-std=c11",
  "-O2",
  "-Wall",
  "-Wextra",
  "-Werror",
  "-o",
  "dist/guest-exec",
  "native/guest-exec.c",
];

export const GUEST_DEBUG_CLANG_ARGS: readonly string[] = [
  "-std=c11",
  "-O2",
  "-Wall",
  "-Wextra",
  "-Werror",
  "-o",
  "dist/guest-debug",
  "native/guest-debug.c",
];

export const GUEST_PROF_CLANG_ARGS: readonly string[] = [
  "-std=c11",
  "-O2",
  "-Wall",
  "-Wextra",
  "-Werror",
  "-o",
  "dist/guest-prof",
  "native/guest-prof.c",
];

export const GUEST_GUARD_ALLOC_CLANG_ARGS: readonly string[] = [
  "-std=c11",
  "-O2",
  "-shared",
  "-fPIC",
  "-Wall",
  "-Wextra",
  "-Werror",
  "-o",
  "dist/libguest-guard-alloc.so",
  "native/guest-guard-alloc.c",
];

export type BuildGuestPlan =
  | { action: "build"; command: string; args: readonly string[] }
  | { action: "skip"; note: string };

export function planGuestBuild(platform: string = process.platform): BuildGuestPlan {
  if (platform !== "linux") {
    return {
      action: "skip",
      note: `skipping dist/guest-exec on ${platform} (native/guest-exec.c requires Linux)`,
    };
  }
  return {
    action: "build",
    command: "clang",
    args: GUEST_CLANG_ARGS,
  };
}

export function runBuildGuest(
  platform: string = process.platform,
  root: string = ROOT,
  write: (line: string) => void = (line: string) => {
    process.stdout.write(line + "\n");
  },
): number {
  const plan = planGuestBuild(platform);
  if (plan.action === "skip") {
    write(plan.note);
    return 0;
  }
  mkdirSync(join(root, "dist"), { recursive: true });
  const result = spawnSync(plan.command, plan.args, {
    cwd: root,
    stdio: "inherit",
  });
  if (result.error !== undefined) {
    process.stderr.write(`build:guest: failed to run ${plan.command}: ${result.error.message}\n`);
    return 1;
  }
  if (result.status !== 0) {
    return result.status === null ? 1 : result.status;
  }
  const dbgResult = spawnSync(plan.command, GUEST_DEBUG_CLANG_ARGS, {
    cwd: root,
    stdio: "inherit",
  });
  if (dbgResult.error !== undefined) {
    process.stderr.write(`build:guest: failed to run ${plan.command} for guest-debug: ${dbgResult.error.message}\n`);
    return 1;
  }
  if (dbgResult.status !== 0) {
    return dbgResult.status === null ? 1 : dbgResult.status;
  }
  const profResult = spawnSync(plan.command, GUEST_PROF_CLANG_ARGS, {
    cwd: root,
    stdio: "inherit",
  });
  if (profResult.error !== undefined) {
    process.stderr.write(`build:guest: failed to run ${plan.command} for guest-prof: ${profResult.error.message}\n`);
    return 1;
  }
  if (profResult.status !== 0) {
    return profResult.status === null ? 1 : profResult.status;
  }
  const guardResult = spawnSync(plan.command, GUEST_GUARD_ALLOC_CLANG_ARGS, {
    cwd: root,
    stdio: "inherit",
  });
  if (guardResult.error !== undefined) {
    process.stderr.write(
      `build:guest: failed to run ${plan.command} for libguest-guard-alloc.so: ${guardResult.error.message}\n`,
    );
    return 1;
  }
  return guardResult.status === null ? 1 : guardResult.status;
}

function parsePlatformArg(argv: readonly string[]): string {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--platform" && i + 1 < argv.length) {
      return argv[i + 1] as string;
    }
  }
  return process.platform;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = runBuildGuest(parsePlatformArg(process.argv.slice(2)));
}
