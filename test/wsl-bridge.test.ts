/**
 * The WSL2 bridge: the names a Windows host and its Linux guest use for the same file.
 *
 * The conversions are pure, so they run on every host: a path is a string, and which
 * separator a Windows path uses does not depend on where the test runs.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  childEnvironment,
  cleanKernelRelease,
  oneLine,
  resetWslGuestProbe,
  toWslPath,
  wslGuestRefusal,
  wslInvocation,
  wslKernelFailure,
  wslMissingFailure,
} from "../src/host/wsl.ts";
import { helperLaunch } from "../src/host/guest-exec.ts";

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
  const invocation = wslInvocation(
    "C:\\repo\\dist\\guest-exec",
    ["--code", "/mnt/c/tmp/code.bin", "--timeout-ms", "2000"],
    "C:\\Users\\me\\AppData\\Local\\Temp\\zerolang-guest-1",
  );
  assert.equal(invocation.command, "wsl.exe");
  assert.deepEqual(invocation.argv, [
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
    invocation.argv.some((arg: string) => arg === "-c" || arg === "/c" || arg === "-Command"),
    false,
    "nothing in the launch asks for a shell",
  );
  assert.ok(invocation.argv.indexOf("--cd") < invocation.argv.indexOf("-e"), "the directory comes before the program");

  const bare = wslInvocation("clang", ["--version"], "");
  assert.deepEqual(bare.argv, ["-e", "clang", "--version"], "no directory named, no --cd");
});

test("a compiler probe runs the compiler itself, not a shell around it", () => {
  const probe = wslInvocation("gcc", ["--version"], "/mnt/c/repo");
  assert.deepEqual(probe.argv, ["--cd", "/mnt/c/repo", "-e", "gcc", "--version"]);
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

test("the environment handed to a Windows launch is a plain record of strings", () => {
  const env: Record<string, string | undefined> = { SystemRoot: "C:\\Windows", Path: "C:\\bin", Unset: undefined };
  const child: Record<string, string> = childEnvironment(env);
  assert.deepEqual(child, { SystemRoot: "C:\\Windows", Path: "C:\\bin" });
  assert.equal(Object.getPrototypeOf(child), Object.prototype, "a plain record, not a prototype-carrying object");
  for (const value of Object.values(child)) assert.equal(typeof value, "string");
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
