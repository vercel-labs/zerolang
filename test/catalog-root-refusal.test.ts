/**
 * A catalog root that cannot be used is a refusal, not a crash.
 *
 * `catalog search`, `catalog show`, `verify --project`, and `verify-elf --project` each read the
 * routine catalog, and each of them must print `{"ok":false,"code":"catalog-unavailable",...}` on
 * `stdout` and exit 1 when no root can be used: a refused `ZERO_CATALOG_DIR`, or Windows with no
 * `ZERO_CATALOG_DIR`, where automatic discovery is off. A project that places nothing from the
 * catalog keeps working without a root at all, because it trusts nothing extra.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import { cli, ROOT, copyCatalogBundle } from "./harness.ts";
import { catalogRootOutcome } from "../src/catalog/place.ts";
import { runEvaluator } from "../src/evaluator.ts";

type RunResult = { status: number; stdout: string; stderr: string };

type Fixture = {
  readonly dir: string;
  /** A catalog root that passes the trust check and holds `core/find_byte@0.0.0`. */
  readonly catalog: string;
  /** A `ZERO_CATALOG_DIR` that every platform refuses: a symbolic link. */
  readonly refused: string;
  /** A project that places `core/find_byte@0.0.0` into its `helper` range. */
  readonly placedProject: string;
  /** A project whose ranges are authored bytes only. */
  readonly authoredProject: string;
  /** An `elf64-pie` project whose single range is authored bytes only. */
  readonly authoredElfProject: string;
};

let fixture: Fixture | null = null;

function runZero(
  args: readonly string[],
  envOverrides: Readonly<Record<string, string | undefined>> = {},
  cwd: string = ROOT,
): RunResult {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], { cwd, env, encoding: "utf8", timeout: 60_000 });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

/**
 * Runs one command in this process with `process.platform` reported as `platform`, so the Windows
 * discovery rule is exercised on any host. It runs the TypeScript source rather than `ZERO_BIN`,
 * because the rule is read from `process.platform`; the commands it drives are the same ones.
 * Output is captured the way the CLI writes it.
 */
function runZeroAsPlatform(args: readonly string[], platform: string): RunResult {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  let stdout = "";
  let stderr = "";
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array): boolean => {
    stdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array): boolean => {
    stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stderr.write;
  let status = -1;
  try {
    Object.defineProperty(process, "platform", { value: platform, configurable: true });
    status = runEvaluator([process.execPath, "src/cli.ts", ...args]);
  } finally {
    if (descriptor !== undefined) Object.defineProperty(process, "platform", descriptor);
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
  return { status, stdout, stderr };
}

function buildFixture(): Fixture {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cat-refusal-"));
  const catalog = join(dir, "catalog");
  mkdirSync(join(catalog, "core"), { recursive: true });
  copyCatalogBundle(join(ROOT, "catalog", "core", "find_byte@0.0.0", "x86_64"), join(catalog, "core", "find_byte@0.0.0"));
  if (process.platform !== "win32") {
    chmodSync(catalog, 0o755);
  }

  const refused = join(dir, "refused-catalog");
  symlinkSync(catalog, refused);

  const keyEnv: Record<string, string | undefined> = {
    ZEROLANG_KEY_FILE: process.env["ZEROLANG_KEY_FILE"],
    ZERO_CATALOG_DIR: catalog,
  };

  function newProject(name: string, args: readonly string[]): string {
    const project = join(dir, name);
    const created = runZero(["create", project, ...args], keyEnv);
    assert.equal(created.status, 0, created.stdout + created.stderr);
    return project;
  }

  const placedProject = newProject("placed", ["--range", "caller:4096:64", "--range", "helper:4160:64", "--leaf", "31 c0 c3"]);
  const placed = runZero(
    ["catalog", "place", "--project", placedProject, "--id", "core/find_byte", "--range", "helper"],
    keyEnv,
  );
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);

  const authoredProject = newProject("authored", ["--range", "main:4096:64", "--leaf", "31 c0 c3"]);

  const authoredElfProject = join(dir, "authored-elf");
  const newAuthoredElf = runZero(["new", authoredElfProject, "--template", "elf64-pie"], keyEnv);
  assert.equal(newAuthoredElf.status, 0, newAuthoredElf.stdout + newAuthoredElf.stderr);

  return { dir, catalog, refused, placedProject, authoredProject, authoredElfProject };
}

function getFixture(): Fixture {
  if (fixture === null) fixture = buildFixture();
  return fixture;
}

after(() => {
  if (fixture !== null) rmSync(fixture.dir, { recursive: true, force: true });
});

function assertCatalogUnavailable(result: RunResult, label: string, messagePattern: RegExp): void {
  assert.equal(result.status, 1, `${label}: exit status (stdout ${result.stdout} stderr ${result.stderr})`);
  assert.equal(result.stderr, "", `${label}: no stack trace on stderr`);
  const parsed = JSON.parse(result.stdout) as Record<string, unknown>;
  assert.equal(parsed["ok"], false, `${label}: ok`);
  assert.equal(parsed["code"], "catalog-unavailable", `${label}: code`);
  const message = parsed["message"];
  assert.equal(typeof message, "string", `${label}: message`);
  assert.match(message as string, messagePattern, `${label}: message names the cause`);
}

test("a refused ZERO_CATALOG_DIR is a catalog-unavailable refusal for all four commands", () => {
  if (process.platform === "win32") {
    // The Windows refusal is the discovery rule below; a symbolic link needs a privilege here.
    return;
  }
  const fx = getFixture();
  const env = { ZERO_CATALOG_DIR: fx.refused, ZEROLANG_KEY_FILE: process.env["ZEROLANG_KEY_FILE"] };
  const refusedPattern = /ZERO_CATALOG_DIR|untrusted|symlink/i;

  assertCatalogUnavailable(
    runZero(["catalog", "search", "--q", "find_byte", "--json"], env),
    "catalog search",
    refusedPattern,
  );
  assertCatalogUnavailable(
    runZero(["catalog", "show", "--id", "core/find_byte", "--json"], env),
    "catalog show",
    refusedPattern,
  );
  assertCatalogUnavailable(
    runZero(["verify", "--project", fx.placedProject, "--json"], env),
    "verify --project",
    refusedPattern,
  );
  assertCatalogUnavailable(
    runZero(["verify-elf", "--project", fx.placedProject, "--elf", join(fx.placedProject, "app"), "--json"], env),
    "verify-elf --project",
    refusedPattern,
  );
});

test("Windows with no ZERO_CATALOG_DIR is a catalog-unavailable refusal for all four commands", () => {
  const fx = getFixture();
  const windowsPattern = /Windows|automatic catalog discovery/i;
  const saved = process.env["ZERO_CATALOG_DIR"];
  delete process.env["ZERO_CATALOG_DIR"];
  try {
    assertCatalogUnavailable(
      runZeroAsPlatform(["catalog", "search", "--q", "find_byte", "--json"], "win32"),
      "catalog search",
      windowsPattern,
    );
    assertCatalogUnavailable(
      runZeroAsPlatform(["catalog", "show", "--id", "core/find_byte", "--json"], "win32"),
      "catalog show",
      windowsPattern,
    );
    assertCatalogUnavailable(
      runZeroAsPlatform(["verify", "--project", fx.placedProject, "--json"], "win32"),
      "verify --project",
      windowsPattern,
    );
    assertCatalogUnavailable(
      runZeroAsPlatform(
        ["verify-elf", "--project", fx.placedProject, "--elf", join(fx.placedProject, "app"), "--json"],
        "win32",
      ),
      "verify-elf --project",
      windowsPattern,
    );
  } finally {
    if (saved !== undefined) process.env["ZERO_CATALOG_DIR"] = saved;
  }
});

test("a project that places nothing from the catalog needs no root, even on Windows", () => {
  const fx = getFixture();
  const env = { ZERO_CATALOG_DIR: fx.refused, ZEROLANG_KEY_FILE: process.env["ZEROLANG_KEY_FILE"] };

  // A refused root is only a problem for a project that places a bundle.
  const verified = runZero(["verify", "--project", fx.authoredProject, "--json"], env);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  assert.equal((JSON.parse(verified.stdout) as { ok: boolean }).ok, true);
  const verifiedElf = runZero(
    ["verify-elf", "--project", fx.authoredElfProject, "--elf", join(fx.authoredElfProject, "app"), "--json"],
    env,
  );
  assert.equal(verifiedElf.status, 0, verifiedElf.stdout + verifiedElf.stderr);
  assert.equal((JSON.parse(verifiedElf.stdout) as { ok: boolean }).ok, true);

  // Same two projects, on Windows with no ZERO_CATALOG_DIR at all.
  const saved = process.env["ZERO_CATALOG_DIR"];
  delete process.env["ZERO_CATALOG_DIR"];
  try {
    const winVerify = runZeroAsPlatform(["verify", "--project", fx.authoredProject, "--json"], "win32");
    assert.equal(winVerify.status, 0, winVerify.stdout + winVerify.stderr);
    assert.equal((JSON.parse(winVerify.stdout) as { ok: boolean }).ok, true);
    const winVerifyElf = runZeroAsPlatform(
      ["verify-elf", "--project", fx.authoredElfProject, "--elf", join(fx.authoredElfProject, "app"), "--json"],
      "win32",
    );
    assert.equal(winVerifyElf.status, 0, winVerifyElf.stdout + winVerifyElf.stderr);
    assert.equal((JSON.parse(winVerifyElf.stdout) as { ok: boolean }).ok, true);
  } finally {
    if (saved !== undefined) process.env["ZERO_CATALOG_DIR"] = saved;
  }
});

test("a usable catalog root keeps all four commands working", () => {
  const fx = getFixture();
  const env = { ZERO_CATALOG_DIR: fx.catalog, ZEROLANG_KEY_FILE: process.env["ZEROLANG_KEY_FILE"] };

  const search = runZero(["catalog", "search", "--q", "find_byte", "--json"], env);
  assert.equal(search.status, 0, search.stdout + search.stderr);
  const searchJson = JSON.parse(search.stdout) as { ok: boolean; matches: { id: string }[] };
  assert.equal(searchJson.ok, true);
  assert.equal(searchJson.matches.some((m) => m.id === "core/find_byte"), true);

  const show = runZero(["catalog", "show", "--id", "core/find_byte", "--json"], env);
  assert.equal(show.status, 0, show.stdout + show.stderr);
  assert.equal((JSON.parse(show.stdout) as { ok: boolean }).ok, true);

  const verify = runZero(["verify", "--project", fx.placedProject, "--json"], env);
  assert.equal(verify.status, 0, verify.stdout + verify.stderr);
  assert.equal((JSON.parse(verify.stdout) as { ok: boolean }).ok, true);

  // `verify-elf` on an ELF image with no placement: no root is read at all.
  const verifyElf = runZero(
    ["verify-elf", "--project", fx.authoredElfProject, "--elf", join(fx.authoredElfProject, "app"), "--json"],
    env,
  );
  assert.equal(verifyElf.status, 0, verifyElf.stdout + verifyElf.stderr);
  assert.equal((JSON.parse(verifyElf.stdout) as { ok: boolean }).ok, true);

  // The placed project's own catalog pass runs with this root: the image behind it is not an
  // ELF, and that is the refusal `verify-elf` reaches once the placement resolved.
  const placedElf = runZero(
    ["verify-elf", "--project", fx.placedProject, "--elf", join(fx.placedProject, "app"), "--json"],
    env,
  );
  assert.equal(placedElf.status, 1, placedElf.stdout + placedElf.stderr);
  assert.equal((JSON.parse(placedElf.stdout) as { code: string }).code, "elf-malformed");
});

test("catalogRootOutcome reports a root it cannot use instead of throwing", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cat-outcome-"));
  const saved = process.env["ZERO_CATALOG_DIR"];
  try {
    // Positive control: an explicit, trusted directory is the root.
    const good = join(dir, "good");
    mkdirSync(good, { recursive: true, mode: 0o755 });
    assert.deepEqual(catalogRootOutcome({ envDir: good }), { ok: true, root: good });

    // A refused override is a value, with the reason the command prints.
    const link = join(dir, "link");
    symlinkSync(good, link);
    const refused = catalogRootOutcome({ envDir: link });
    assert.equal(refused.ok, false);
    if (!refused.ok) {
      assert.equal(refused.code, "catalog-unavailable");
      assert.match(refused.message, /symlink|untrusted/i);
    }

    // Windows without an explicit catalog has no discovery at all.
    delete process.env["ZERO_CATALOG_DIR"];
    const windows = catalogRootOutcome({ envDir: null, platform: "win32" });
    assert.equal(windows.ok, false);
    if (!windows.ok) {
      assert.equal(windows.code, "catalog-unavailable");
      assert.match(windows.message, /automatic catalog discovery is disabled on Windows/i);
    }

    // Discovery that finds only untrusted directories is unavailable, not a fallback.
    const untrusted = join(dir, "untrusted-catalog");
    mkdirSync(join(untrusted, "catalog", "core", "dummy@0.0.0"), { recursive: true });
    writeFileSync(join(untrusted, "catalog", "core", "dummy@0.0.0", "manifest.json"), "{}\n");
    if (process.platform !== "win32") {
      chmodSync(join(untrusted, "catalog"), 0o777);
      const discovered = catalogRootOutcome({
        envDir: null,
        execPath: join(untrusted, "bin", "zero"),
        moduleUrl: new URL(`file://${join(untrusted, "src", "catalog", "place.ts")}`).href,
        quiet: true,
      });
      assert.equal(discovered.ok, false);
      if (!discovered.ok) {
        assert.equal(discovered.code, "catalog-unavailable");
        assert.match(discovered.message, /no trusted routine catalog found|untrusted/i);
      }
      chmodSync(join(untrusted, "catalog"), 0o755);
    }
  } finally {
    if (saved === undefined) delete process.env["ZERO_CATALOG_DIR"];
    else process.env["ZERO_CATALOG_DIR"] = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});
