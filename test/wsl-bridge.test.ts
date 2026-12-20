/**
 * The WSL2 bridge: the names a Windows host and its Linux guest use for the same file.
 *
 * The conversions are pure, so they run on every host: a path is a string, and which
 * separator a Windows path uses does not depend on where the test runs.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  cleanKernelRelease,
  guestEnvironment,
  oneLine,
  resetWslGuestProbe,
  toWslPath,
  wslExecutable,
  wslGuestRefusal,
  wslInvocation,
  wslKernelFailure,
  wslMissingFailure,
  wslUntrustedHostFailure,
} from "../src/host/wsl.ts";
import { helperLaunch, windowsHelperLaunch } from "../src/host/guest-exec.ts";

/** A UTF-16LE answer, as a console-attached `wsl.exe` can give one, read back as text. */
function utf16le(text: string): string {
  let out: string = "";
  for (let i = 0; i < text.length; i += 1) out += text.charAt(i) + "\u0000";
  return out;
}

test("a Windows path becomes the name the guest opens", () => {
  assert.equal(toWslPath("C:\\Users\\me\\AppData\\Local\\Temp\\code.bin"), "/mnt/c/Users/me/AppData/Local/Temp/code.bin");
  assert.equal(toWslPath("c:\\a\\b"), "/mnt/c/a/b");
  assert.equal(toWslPath("C:/a/b"), "/mnt/c/a/b");
  assert.equal(toWslPath("D:\\project\\native\\guest-exec.c"), "/mnt/d/project/native/guest-exec.c");
  assert.equal(toWslPath("C:\\"), "/mnt/c/");
  assert.equal(toWslPath("C:"), "/mnt/c");
  assert.equal(toWslPath("C:relative\\path"), "/mnt/c/relative/path", "a drive-relative path is read from the drive root");
});

test("an extended-length Windows path loses the prefix a guest cannot open", () => {
  assert.equal(toWslPath("\\\\?\\C:\\very\\long\\path"), "/mnt/c/very/long/path");
  assert.equal(toWslPath("\\\\?\\UNC\\server\\share\\file"), "//server/share/file", "the UNC prefix becomes the path it stands for");
  assert.equal(toWslPath("\\\\server\\share\\file"), "//server/share/file");
});

test("a path that is not a Windows drive path keeps its meaning", () => {
  assert.equal(toWslPath("/mnt/c/a/b"), "/mnt/c/a/b", "a path already in guest form is not converted again");
  assert.equal(toWslPath("/usr/local/bin/clang"), "/usr/local/bin/clang");
  assert.equal(toWslPath("code.bin"), "code.bin");
  assert.equal(toWslPath("dist\\guest-exec"), "dist/guest-exec", "a relative path stays relative and only changes separator");
  assert.equal(toWslPath(""), "");
});

test("the launch names the guest's directory, then an argument vector after -e", () => {
  const argv = wslInvocation(
    "C:\\repo\\dist\\guest-exec",
    ["--code", "/mnt/c/tmp/code.bin", "--timeout-ms", "2000"],
    "C:\\Users\\me\\AppData\\Local\\Temp\\zerolang-guest-1",
  );
  assert.deepEqual(argv, [
    "--cd",
    "/mnt/c/Users/me/AppData/Local/Temp/zerolang-guest-1",
    "-e",
    "/mnt/c/repo/dist/guest-exec",
    "--code",
    "/mnt/c/tmp/code.bin",
    "--timeout-ms",
    "2000",
  ]);
  assert.equal(
    argv.some((arg: string) => arg === "-c" || arg === "/c" || arg === "-Command"),
    false,
    "nothing in the launch asks for a shell",
  );
  assert.ok(argv.indexOf("--cd") < argv.indexOf("-e"), "the directory comes before the program");

  const bare = wslInvocation("clang", ["--version"], "");
  assert.deepEqual(bare, ["-e", "clang", "--version"], "no directory named, no --cd");
});

test("a compiler probe runs the compiler itself, not a shell around it", () => {
  const probe = wslInvocation("gcc", ["--version"], "/mnt/c/repo");
  assert.deepEqual(probe, ["--cd", "/mnt/c/repo", "-e", "gcc", "--version"]);
});

test("a program's message is collapsed to one line and capped", () => {
  assert.equal(oneLine("  no \r\n distribution\t installed  \r\n"), "no distribution installed");
  assert.equal(oneLine(""), "");
  const long: string = "x".repeat(400);
  const capped: string = oneLine(long);
  assert.equal(capped.length, 303, "300 characters and an ellipsis");
  assert.ok(capped.endsWith("..."));
});

test("a host with no WSL is refused, and the refusal says what to install", () => {
  const refusal = wslMissingFailure();
  assert.equal(refusal.error, "wsl-missing");
  assert.match(refusal.detail, /WSL2 is not installed/);
  assert.match(refusal.detail, /wsl --install/);
});

test("the environment handed to a Windows launch keeps the launcher's own variables and nothing else", () => {
  const env: Record<string, string | undefined> = {
    SystemRoot: "C:\\Windows",
    windir: "C:\\Windows",
    TEMP: "C:\\Users\\me\\AppData\\Local\\Temp",
    Path: "C:\\bin",
    Unset: undefined,
    WSLENV: "LD_PRELOAD/p",
    LD_PRELOAD: "C:\\project\\evil.dll",
    ZEROLANG_KEY_FILE: "C:\\project\\receipt.key",
  };
  const child: Record<string, string> = guestEnvironment(env);
  assert.equal(child.LD_PRELOAD, undefined, "a loader path never crosses into the guest");
  assert.equal(child.ZEROLANG_KEY_FILE, undefined, "the evaluator's key path never crosses into the guest");
  assert.equal(child.WSLENV, "", "an inherited WSLENV is cleared, so no variable is shared");
  assert.equal(Object.getPrototypeOf(child), Object.prototype, "a plain record, not a prototype-carrying object");
  for (const value of Object.values(child)) assert.equal(typeof value, "string");
  assert.deepEqual(child, {
    SystemRoot: "C:\\Windows",
    windir: "C:\\Windows",
    TEMP: "C:\\Users\\me\\AppData\\Local\\Temp",
    WSLENV: "",
  });
});

test("the guest launcher is the wsl.exe under the Windows directory, never one the project ships", () => {
  const planted = mkdtempSync(join(tmpdir(), "zerolang-660-planted-"));
  try {
    const plantedWsl = join(planted, "wsl.exe");
    writeFileSync(plantedWsl, "not the guest launcher", "utf8");
    // The project directory goes on PATH and is the process's own directory; neither may name
    // the program that starts the guest.
    const env: Record<string, string | undefined> = {
      SystemRoot: "C:\\Windows",
      PATH: planted + ";C:\\Windows\\System32",
      Path: planted + ";C:\\Windows\\System32",
      cwd: planted,
    };
    assert.equal(wslExecutable(env, "win32"), "C:\\Windows\\System32\\wsl.exe");
    assert.equal(wslExecutable(env, "win32").startsWith(planted), false, "a planted wsl.exe is never the launcher");
    assert.equal(wslExecutable({ SystemRoot: "C:\\Windows\\" }, "win32"), "C:\\Windows\\System32\\wsl.exe", "a trailing separator is not doubled");
    assert.equal(wslExecutable({ windir: "C:\\Windows" }, "win32"), "C:\\Windows\\System32\\wsl.exe", "windir names the same directory");
    assert.equal(wslExecutable({ PATH: planted }, "win32"), "", "PATH alone names no trusted launcher");
    assert.equal(wslExecutable({}, "win32"), "", "a host with no Windows directory names no launcher");
    assert.equal(wslExecutable({ SystemRoot: "C:\\Windows" }, "linux"), "", "only a Windows host launches the guest this way");
    assert.equal(wslExecutable({ SystemRoot: "relative" }, "win32"), "", "a Windows directory that is not absolute names no launcher");

    const launch = windowsHelperLaunch(
      "C:\\repo\\dist\\guest-exec",
      ["--code", "/mnt/c/tmp/code.bin"],
      "C:\\Users\\me\\AppData\\Local\\Temp\\zerolang-guest-1",
      env,
    );
    assert.equal(launch.command, "C:\\Windows\\System32\\wsl.exe", "the launch starts the trusted launcher");
    assert.deepEqual(launch.argv, [
      "--cd",
      "/mnt/c/Users/me/AppData/Local/Temp/zerolang-guest-1",
      "-e",
      "/mnt/c/repo/dist/guest-exec",
      "--code",
      "/mnt/c/tmp/code.bin",
    ]);
    assert.equal(launch.env.WSLENV, "");
    assert.equal(launch.env.PATH, undefined, "the host PATH does not reach the guest launcher");
    assert.equal(launch.env.Path, undefined);
    assert.equal(launch.refusal.error, "");

    // A host that names no Windows directory gets a refusal instead of a bare `wsl.exe`.
    const unresolved = windowsHelperLaunch("guest-exec", [], "/tmp", { PATH: planted });
    assert.equal(unresolved.command, "", "no bare name is ever the command");
    assert.equal(unresolved.refusal.error, "wsl-missing");
    assert.match(unresolved.refusal.detail, /System32|Windows directory/);
    assert.deepEqual(unresolved.argv, []);
    assert.equal(wslUntrustedHostFailure().error, "wsl-missing");
  } finally {
    rmSync(planted, { recursive: true, force: true });
  }
});

test("a WSL2 kernel passes the probe", () => {
  const releases: string[] = [
    "5.15.153.1-microsoft-standard-WSL2",
    "4.19.128-microsoft-standard",
    "6.6.87.2-microsoft-standard-WSL2",
  ];
  for (const release of releases) assert.equal(wslKernelFailure(release).error, "", release);
  assert.equal(wslKernelFailure("5.15.90.1-microsoft-standard-WSL2\r\n").error, "", "a trailing newline is not part of the release");
  assert.equal(wslKernelFailure("\ufeff5.15.90.1-microsoft-standard-WSL2").error, "", "a byte-order mark is not part of the release");
  assert.equal(wslKernelFailure(utf16le("5.15.90.1-microsoft-standard-WSL2")).error, "", "a UTF-16 answer is read as the release it spells");
});

test("a WSL1 kernel is refused, and says which way to fix it", () => {
  const refusal = wslKernelFailure("4.4.0-19041-Microsoft");
  assert.equal(refusal.error, "wsl-not-wsl2");
  assert.match(refusal.detail, /WSL1/);
  assert.match(refusal.detail, /wsl --set-version/);
  assert.equal(wslKernelFailure(utf16le("4.4.0-19041-Microsoft")).error, "wsl-not-wsl2", "UTF-16 does not hide a WSL1 kernel");
});

test("an empty kernel answer means no distribution started", () => {
  const empty = wslKernelFailure("   ");
  assert.equal(empty.error, "wsl-no-distribution");
  assert.match(empty.detail, /wsl --install/);
});

test("kernel output is cleaned of a byte-order mark, nulls, and padding", () => {
  assert.equal(cleanKernelRelease("\ufeff5.15.0-microsoft-standard-WSL2\r\n"), "5.15.0-microsoft-standard-WSL2");
  assert.equal(cleanKernelRelease(utf16le("6.6.0-microsoft-standard-WSL2")), "6.6.0-microsoft-standard-WSL2");
  assert.equal(cleanKernelRelease(""), "");
});

test("a host that runs the guest directly starts the helper itself, with no environment", () => {
  if (process.platform === "win32") {
    /* This is the launch decision every other host makes, and the one Windows replaces. */
    return;
  }
  const launch = helperLaunch("/usr/bin/guest-exec", ["--code", "/tmp/code.bin"], "/tmp");
  assert.equal(launch.command, "/usr/bin/guest-exec", "the helper is the program that starts");
  assert.deepEqual(launch.argv, ["--code", "/tmp/code.bin"], "its arguments are the argument vector");
  assert.equal(launch.cwd, "/tmp");
  assert.deepEqual(launch.env, {}, "an empty environment, so nothing outside the vector chooses the program");
  assert.equal(launch.refusal.error, "");
});

test("the guest probe answers the same way twice", () => {
  if (process.platform !== "win32") {
    /* Everywhere but Windows the direct launch is chosen, so no probe runs on any path this
     * test can take here; the conversion above is the part that applies. */
    return;
  }
  resetWslGuestProbe();
  const first = wslGuestRefusal();
  resetWslGuestProbe();
  const second = wslGuestRefusal();
  assert.equal(first.error, second.error);
  assert.equal(first.detail, second.detail);
});
