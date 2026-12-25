import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { readProjectExceptions } from "../src/audit/exceptions.ts";
import { readBoundedNoFollow } from "../src/coverage/exclusions.ts";
import { readFuzzConfig } from "../src/fuzz/project-fuzz.ts";
import { readRegularFileBounded } from "../src/host/cli.ts";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zl-win-nofollow-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("readProjectExceptions refuses live and dangling symlinks when O_NOFOLLOW is 0", () => {
  withTempDir((dir) => {
    const absentDir = join(dir, "absent");
    mkdirSync(absentDir);
    assert.deepEqual(readProjectExceptions(absentDir, 0), { kind: "absent" });

    const realDir = join(dir, "real");
    mkdirSync(realDir);
    writeFileSync(join(realDir, "exceptions.json"), '{"schema":"zerolang-exceptions-v1","max_exceptions":0,"exceptions":[]}\n');
    const ok = readProjectExceptions(realDir, 0);
    assert.equal(ok.kind, "present");

    const outside = join(dir, "outside.json");
    writeFileSync(outside, '{"schema":"zerolang-exceptions-v1","max_exceptions":0,"exceptions":[]}\n');

    const symDir = join(dir, "sym");
    mkdirSync(symDir);
    symlinkSync(outside, join(symDir, "exceptions.json"));
    const symZero = readProjectExceptions(symDir, 0);
    assert.equal(symZero.kind, "error");
    if (symZero.kind === "error") {
      assert.equal(symZero.code, "exception-invalid");
    }
    const symDefault = readProjectExceptions(symDir);
    assert.equal(symDefault.kind, "error");

    const danglingDir = join(dir, "dangling");
    mkdirSync(danglingDir);
    symlinkSync(join(dir, "missing.json"), join(danglingDir, "exceptions.json"));
    const danglingZero = readProjectExceptions(danglingDir, 0);
    assert.equal(danglingZero.kind, "error");
    if (danglingZero.kind === "error") {
      assert.equal(danglingZero.code, "exception-invalid");
    }
    const danglingDefault = readProjectExceptions(danglingDir);
    assert.equal(danglingDefault.kind, "error");
  });
});

test("readBoundedNoFollow refuses live and dangling symlinks when O_NOFOLLOW is 0", () => {
  withTempDir((dir) => {
    const regular = join(dir, "exclusions.json");
    writeFileSync(regular, '{"schema":"zerolang-coverage-exclusions-v1","max_exclusions":0,"entries":[]}\n');
    const ok = readBoundedNoFollow(regular, "exclusions file", 0);
    assert.equal(ok.ok, true);

    const liveLink = join(dir, "live-link.json");
    symlinkSync(regular, liveLink);
    const liveZero = readBoundedNoFollow(liveLink, "exclusions file", 0);
    assert.equal(liveZero.ok, false);
    if (liveZero.ok === false) {
      assert.equal(liveZero.code, "cov-exclusions-invalid");
    }
    const liveDefault = readBoundedNoFollow(liveLink, "exclusions file");
    assert.equal(liveDefault.ok, false);

    const danglingLink = join(dir, "dangling-link.json");
    symlinkSync(join(dir, "missing.json"), danglingLink);
    const danglingZero = readBoundedNoFollow(danglingLink, "exclusions policy", 0);
    assert.equal(danglingZero.ok, false);
    if (danglingZero.ok === false) {
      assert.equal(danglingZero.code, "cov-exclusions-invalid");
    }
    const danglingDefault = readBoundedNoFollow(danglingLink, "exclusions policy");
    assert.equal(danglingDefault.ok, false);
  });
});

test("readFuzzConfig refuses live and dangling symlinks when O_NOFOLLOW is 0", () => {
  withTempDir((dir) => {
    const absentProj = join(dir, "absent");
    mkdirSync(join(absentProj, "tests"), { recursive: true });
    assert.equal(readFuzzConfig(absentProj, 0).ok, true);

    const regularProj = join(dir, "regular");
    mkdirSync(join(regularProj, "tests"), { recursive: true });
    writeFileSync(
      join(regularProj, "tests", "fuzz.json"),
      '{"schema":"zerolang-fuzz-v1","seed":7,"iterations":10,"max_input":64}\n',
    );
    const ok = readFuzzConfig(regularProj, 0);
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.equal(ok.config.seed, 7);
    }

    const outside = join(dir, "outside-fuzz.json");
    writeFileSync(outside, '{"schema":"zerolang-fuzz-v1","seed":9}\n');

    const symProj = join(dir, "sym");
    mkdirSync(join(symProj, "tests"), { recursive: true });
    symlinkSync(outside, join(symProj, "tests", "fuzz.json"));
    const symZero = readFuzzConfig(symProj, 0);
    assert.equal(symZero.ok, false);
    if (symZero.ok === false) {
      assert.equal(symZero.code, "fuzz-config-invalid");
    }
    const symDefault = readFuzzConfig(symProj);
    assert.equal(symDefault.ok, false);

    const danglingProj = join(dir, "dangling");
    mkdirSync(join(danglingProj, "tests"), { recursive: true });
    symlinkSync(join(dir, "missing-fuzz.json"), join(danglingProj, "tests", "fuzz.json"));
    const danglingZero = readFuzzConfig(danglingProj, 0);
    assert.equal(danglingZero.ok, false);
    if (danglingZero.ok === false) {
      assert.equal(danglingZero.code, "fuzz-config-invalid");
    }
    const danglingDefault = readFuzzConfig(danglingProj);
    assert.equal(danglingDefault.ok, false);
  });
});

test("readRegularFileBounded refuses live and dangling symlinks when O_NOFOLLOW is 0", () => {
  withTempDir((dir) => {
    const seed = join(dir, "seed.bin");
    writeFileSync(seed, Buffer.from([1, 2, 3, 4]));
    const ok = readRegularFileBounded(seed, 64, 0);
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.deepEqual(ok.bytes, [1, 2, 3, 4]);
    }

    const liveLink = join(dir, "seed-link.bin");
    symlinkSync(seed, liveLink);
    const liveZero = readRegularFileBounded(liveLink, 64, 0);
    assert.equal(liveZero.ok, false);
    if (liveZero.ok === false) {
      assert.equal(liveZero.kind, "unreadable");
    }
    const liveDefault = readRegularFileBounded(liveLink, 64);
    assert.equal(liveDefault.ok, false);

    const danglingLink = join(dir, "seed-dangling.bin");
    symlinkSync(join(dir, "missing-seed.bin"), danglingLink);
    const danglingZero = readRegularFileBounded(danglingLink, 64, 0);
    assert.equal(danglingZero.ok, false);
    if (danglingZero.ok === false) {
      assert.equal(danglingZero.kind, "unreadable");
    }
    const danglingDefault = readRegularFileBounded(danglingLink, 64);
    assert.equal(danglingDefault.ok, false);
  });
});
