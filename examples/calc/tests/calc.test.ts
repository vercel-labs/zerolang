import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyLeaf } from "../../../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../../../src/verify/isa-profile.ts";
import { parseHexInput } from "../../../src/verify/parse-hex.ts";
import { DEFAULT_LIMITS, guestBinaryExists, runGuest } from "../../../src/host/guest-exec.ts";
import { wslGuestRefusal } from "../../../src/host/wsl.ts";

const DIR = fileURLToPath(new URL("..", import.meta.url));
const HEX_PATH = join(DIR, "src", "x86_64", "calc.hex");

const CASES: readonly (readonly [string, string])[] = [
  ["", "0"],
  ["42", "42"],
  ["2+3*4", "14"],
  ["(2+3)*4", "20"],
  ["20-12/3", "16"],
  ["10/0", "0"],
  ["10%0", "0"],
  ["17%5+2*3", "8"],
  ["((10+2)*(5-2))/6", "6"],
  ["10 - (2 + 3) * 2", "0"],
  ["-5+10", "5"],
  ["-(2+3)", "-5"],
  ["3*-2", "-6"],
  ["(((1+2)*(3+4))-5)/4", "4"],
  ["100 - 20 - 30", "50"],
  ["24 / 6 / 2", "2"],
  ["2 * 3 + 4 * 5", "26"],
  ["--5", "5"],
  ["(3)*(4)", "12"],
  ["-10 / 3", "-3"],
  ["-10 % 3", "-1"],
];

test("examples/calc verifies under zerolang-func-v2", () => {
  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const verdict = verifyLeaf(parsed.bytes, FUNC_V2_PROFILE);
  assert.equal(verdict.ok, true, verdict.message);
  assert.equal(verdict.code, "verified");
  assert.equal(verdict.leaf.bytes, 1009);
  assert.equal(verdict.facts?.loops, 1);
  assert.equal(verdict.facts?.calls, 0);
});

const canRunGuest =
  guestBinaryExists() && (process.platform === "linux" || (process.platform === "win32" && wslGuestRefusal().error === ""));

test(
  "examples/calc evaluates all 21 expressions in the isolated guest",
  { skip: canRunGuest ? false : "guest-exec unavailable on this host" },
  () => {
    const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const code = Uint8Array.from(parsed.bytes);
    for (const [expr, expected] of CASES) {
      const reply = runGuest({
        code,
        stdin: Buffer.from(expr, "utf8"),
        limits: DEFAULT_LIMITS,
        trace: false,
        maxSteps: 0,
        requireNamespaces: true,
        unverified: false,
        profileId: FUNC_V2_PROFILE.id,
      });
      assert.equal(reply.error, "", `expr ${JSON.stringify(expr)}: ${reply.detail}`);
      assert.equal(reply.run.ok, true, `expr ${JSON.stringify(expr)} failed: ${reply.run.outcome}`);
      assert.equal(reply.run.resultDec, expected, `expr ${JSON.stringify(expr)}`);
    }
  },
);
