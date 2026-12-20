/**
 * The WSL2 bridge: how a Windows host reaches a Linux guest.
 *
 * `guest-exec` is a Linux program. It needs unprivileged namespaces, ptrace, and seccomp-bpf,
 * and a Windows process has none of the three, so a host running Windows does not run the
 * helper itself: it starts WSL2 through `wsl.exe -e` and the helper runs inside the guest.
 * The guest sees the host's files under `/mnt/<drive>/...`, so every path crosses the
 * boundary through `toWslPath`, and the compiler that builds the helper runs in the guest
 * too, where the C library and kernel headers it links against are.
 *
 * Everything here is a pure conversion or one probe. Nothing starts a shell, so nothing in a
 * project's directory or environment can change which program the guest runs.
 */
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";

import type { Failure } from "./protocol.ts";

/** The Windows program that starts the Linux guest, as a command name for messages. */
export const WSL_EXECUTABLE: string = "wsl.exe";

/** Where WSL2 mounts each Windows drive. */
const WSL_DRIVE_ROOT: string = "/mnt/";

/** Compilers the guest builder tries, in order. Both build the helper from the same C11 file. */
const GUEST_COMPILERS: readonly string[] = ["clang", "gcc"];

/** Windows names a path with `\`, and a guest program opens it with `/`. */
function toSlashes(path: string): string {
  return path.split("\\").join("/");
}

function isDriveLetter(code: number): boolean {
  const upper: boolean = code >= 65 && code <= 90;
  const lower: boolean = code >= 97 && code <= 122;
  return upper || lower;
}

/**
 * The name a WSL2 guest opens for a Windows path: `C:\a\b` is `/mnt/c/a/b`.
 *
 * The extended-length prefix `\\?\` is not part of a name a guest can open, so it is dropped
 * first, and the `\\?\UNC\` form becomes the `\\server\share` path it stands for. A
 * drive-relative `C:a` means something only inside the process that resolved it, so it is
 * read from the drive root; every path the host passes is absolute anyway. A path that names
 * no drive only has its separators changed, which keeps a relative path inside the run
 * directory relative, and a path already in guest form comes back unchanged.
 */
export function toWslPath(path: string): string {
  let text: string = path;
  if (text.startsWith("\\\\?\\UNC\\")) {
    text = "\\\\" + text.slice("\\\\?\\UNC\\".length);
  } else if (text.startsWith("\\\\?\\")) {
    text = text.slice("\\\\?\\".length);
  }
  if (text.length >= 2 && text.charAt(1) === ":" && isDriveLetter(text.charCodeAt(0))) {
    const drive: string = WSL_DRIVE_ROOT + text.charAt(0).toLowerCase();
    const rest: string = toSlashes(text.slice(2));
    if (rest === "") return drive;
    if (rest.charAt(0) !== "/") return drive + "/" + rest;
    return drive + rest;
  }
  return toSlashes(text);
}

/**
 * The command and argument vector that run `binary` in `directory` inside the guest.
 *
 * `--cd` names the guest's working directory, because the host's own working directory has
 * to stay a Windows path for `wsl.exe` itself to start in. `-e` then takes the program and
 * each of its arguments as a separate argv entry, so no shell parses any of them, and the
 * caller has already converted the paths among the arguments. An empty `directory` leaves
 * the guest in the distribution's default directory. Only the vector is built here: the
 * program is the absolute path `wslExecutable` names, so no call site can start a bare
 * `wsl.exe` that Windows would resolve from the working directory.
 */
export function wslInvocation(
  binary: string,
  args: readonly string[],
  directory: string,
): string[] {
  const argv: string[] = [];
  if (directory !== "") {
    argv.push("--cd");
    argv.push(toWslPath(directory));
  }
  argv.push("-e", toWslPath(binary));
  for (const arg of args) argv.push(arg);
  return argv;
}

/**
 * The environment for a Windows launch, as a plain `Record<string, string>`, holding only the
 * variables `wsl.exe` itself reads.
 *
 * The non-Windows launch hands the helper an empty environment, and a Windows launch has to keep
 * that promise: a variable listed in `WSLENV` crosses into the guest, and one naming a shared
 * library or a loader path would put code of the host's choosing inside the helper that runs
 * untrusted bytes. `process.env` also types every value as possibly undefined, and
 * `scriptc --strict` cannot lower that optional shape into the record a spawn option takes, so
 * the allowlist does both jobs. `WSLENV` is set to the empty string, so nothing crosses.
 */
export function guestEnvironment(env: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  const keys: string[] = Object.keys(env);
  for (let i = 0; i < keys.length; i++) {
    const key: string = keys[i] as string;
    if (!isGuestEnvironmentKey(key)) continue;
    const value: string | undefined = env[key];
    if (value !== undefined) out[key] = value;
  }
  out.WSLENV = "";
  return out;
}

/**
 * The Windows variables `wsl.exe` needs to find its own binaries: where Windows is, where the
 * system drive is, and where temporary files go. Nothing a guest can name.
 */
const GUEST_ENVIRONMENT_KEYS: readonly string[] = ["SystemRoot", "windir", "SystemDrive", "COMSPEC", "ComSpec", "TEMP", "TMP"];

function isGuestEnvironmentKey(key: string): boolean {
  for (let i = 0; i < GUEST_ENVIRONMENT_KEYS.length; i++) {
    if (key.toLowerCase() === (GUEST_ENVIRONMENT_KEYS[i] as string).toLowerCase()) return true;
  }
  return false;
}

/** The Windows directory the process was started under, or an empty string. */
function windowsDirectory(env: Record<string, string | undefined>): string {
  const keys: string[] = Object.keys(env);
  for (let i = 0; i < keys.length; i++) {
    const key: string = keys[i] as string;
    if (key.toLowerCase() !== "systemroot" && key.toLowerCase() !== "windir") continue;
    const value: string | undefined = env[key];
    if (value === undefined) continue;
    if (value.length >= 2 && value.charAt(1) === ":" && isDriveLetter(value.charCodeAt(0))) return value;
  }
  return "";
}

/**
 * The absolute path of `wsl.exe`, or an empty string when the host does not name one.
 *
 * A launch never resolves `wsl.exe` as a bare name: Windows searches the working directory
 * before the system directories, so a project that ships its own `wsl.exe` would be the program
 * that starts the guest, running as the user, outside the resolution this module trusts. The path
 * comes from the Windows directory the host declares, never from `PATH` and never from the
 * project, and it names `System32` under that directory.
 */
export function wslExecutable(env: Record<string, string | undefined>, platform: string = process.platform): string {
  if (platform !== "win32") return "";
  const root: string = windowsDirectory(env);
  if (root === "") return "";
  let base: string = root;
  while (base.length > 3 && (base.endsWith("\\") || base.endsWith("/"))) base = base.slice(0, base.length - 1);
  return base + "\\System32\\" + WSL_EXECUTABLE;
}

/**
 * The directory a Windows launch starts `wsl.exe` in: the user's temporary directory, never the
 * directory the command was invoked from.
 */
export function wslLaunchDirectory(): string {
  return tmpdir();
}


/**
 * A kernel release string, as `uname -r` prints it, read back into a substring search form.
 * A console-attached `wsl.exe` can answer in UTF-16, and a release string holds no null, so
 * the nulls are removed before the probe reads what is left.
 */
export function cleanKernelRelease(text: string): string {
  let out: string = text;
  if (out.charCodeAt(0) === 0xfeff) out = out.slice(1);
  return out.split("\u0000").join("").trim();
}

/**
 * Whether the release string names a WSL2 kernel. WSL2 reports a kernel built for the guest,
 * with `microsoft-standard` in its release; WSL1 reports a Windows-version release such as
 * `4.4.0-19041-Microsoft`, because it translates Linux calls to Windows ones instead of
 * running a kernel. WSL1 has no namespaces and no ptrace, so it cannot host the helper.
 */
export function wslKernelFailure(release: string): Failure {
  const text: string = cleanKernelRelease(release);
  if (text === "") {
    return {
      error: "wsl-no-distribution",
      detail:
        "wsl.exe started no Linux distribution, and run-leaf, run-elf, test, and fuzz need a Linux guest (install one with: wsl --install -d Ubuntu)",
    };
  }
  if (text.toLowerCase().indexOf("microsoft-standard") >= 0) return { error: "", detail: "" };
  return {
    error: "wsl-not-wsl2",
    detail:
      "the default WSL distribution runs kernel " +
      text +
      ", which is WSL1, and the guest needs WSL2 (`wsl --set-default-version 2`, then `wsl --set-version <distribution> 2`)",
  };
}

/**
 * A message a Windows program printed, as one line with no repeated spaces, capped so a
 * failure detail stays a detail.
 */
export function oneLine(text: string): string {
  const words: string[] = cleanKernelRelease(text)
    .split("\t")
    .join(" ")
    .split("\r")
    .join(" ")
    .split("\n")
    .join(" ")
    .split(" ");
  let out: string = "";
  for (const word of words) {
    if (word === "") continue;
    out = out === "" ? word : out + " " + word;
  }
  return out.length <= 300 ? out : out.slice(0, 300) + "...";
}

/** The refusal for a host with no WSL at all: no `wsl.exe`, or one with nothing installed. */
export function wslMissingFailure(): Failure {
  return {
    error: "wsl-missing",
    detail:
      "WSL2 is not installed on this host, and run-leaf, run-elf, test, and fuzz need a Linux guest (install it with: wsl --install)",
  };
}

/** The probe's answer for this process: null until the guest has been asked once. */
let guestProbe: Failure | null = null;

/** Ask the guest again, which a test that runs more than one probe needs. */
export function resetWslGuestProbe(): void {
  guestProbe = null;
}

/**
 * Whether this host can start a Linux guest, as a refusal or an empty failure.
 *
 * The answer is cached because it cannot change while this process lives, and because a fuzz
 * run starts the guest thousands of times: one probe, not one probe per run.
 */
export function wslGuestRefusal(): Failure {
  if (guestProbe !== null) return guestProbe;
  guestProbe = probeGuest();
  return guestProbe;
}

/** The refusal for a host whose Windows directory the process does not name. */
export function wslUntrustedHostFailure(): Failure {
  return {
    error: "wsl-missing",
    detail:
      "wsl.exe was not found under the Windows directory (SystemRoot), and run-leaf, run-elf, test, and fuzz need a Linux guest (install it with: wsl --install)",
  };
}

function probeGuest(): Failure {
  const executable: string = wslExecutable(process.env);
  if (executable === "") return wslUntrustedHostFailure();
  const result = spawnSync(executable, ["-e", "uname", "-r"], {
    cwd: wslLaunchDirectory(),
    encoding: "utf8",
    timeout: 30_000,
    env: guestEnvironment(process.env),
    windowsHide: true,
  });
  if (result.error !== undefined) return wslMissingFailure();
  if (result.status !== 0) {
    const why: string = oneLine(result.stderr ?? "");
    /* Windows 11 ships a `wsl.exe` that starts and then says WSL is not installed, so a
     * failed start is not the only shape of "there is no guest here". */
    if (why.toLowerCase().indexOf("not installed") >= 0) return wslMissingFailure();
    const because: string = why === "" ? "" : " (" + why + ")";
    return {
      error: "wsl-no-distribution",
      detail: "wsl.exe could not start a Linux distribution" + because + " (install one with: wsl --install -d Ubuntu)",
    };
  }
  return wslKernelFailure(result.stdout ?? "");
}

/**
 * The first compiler the guest has, in preference order, or an empty string. Each probe runs
 * the compiler itself with `--version`: a compiler that is there answers with its version and
 * exits 0, and one that is not is a failed start rather than a program that ran.
 */
export function guestCompiler(): string {
  const executable: string = wslExecutable(process.env);
  if (executable === "") return "";
  for (const name of GUEST_COMPILERS) {
    const result = spawnSync(executable, ["-e", name, "--version"], {
      cwd: wslLaunchDirectory(),
      encoding: "utf8",
      timeout: 30_000,
      env: guestEnvironment(process.env),
      windowsHide: true,
    });
    if (result.error === undefined && result.status === 0) return name;
  }
  return "";
}
