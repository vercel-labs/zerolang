/**
 * The isolation check the CI job runs, run here so a broken check fails the suite too.
 * It reads the working tree, so it needs nothing but the sources.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

import { ROOT } from "../harness.ts";

const SCRIPT: string = join(ROOT, "scripts", "check-experimental-isolation.ts");

test("the experimental isolation check passes on this tree", () => {
  const result = spawnSync(process.execPath, [SCRIPT], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });

  assert.equal(result.status, 0, result.stderr ?? "");
  assert.equal(result.stderr, "");
  assert.match(result.stdout, /^check-experimental-isolation: \d+ files under src\/, 1 importing experimental code \(src\/cli\.ts\), clean\n$/);
});
