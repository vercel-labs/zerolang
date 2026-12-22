/**
 * Experimental flags and the shipped binary agree: what the source entry point does with
 * `--experimental` and `ZERO_EXPERIMENTAL`, `dist/zero` does too, byte for byte.
 *
 * The comparison needs the binary that `pnpm run build` writes. `pnpm run test:node` alone
 * does not build it, so the test skips with a reason instead of failing there. The parity
 * script carries the same cases through the release gate, where a missing binary fails.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

import { ROOT } from "../harness.ts";
import { EXPERIMENTAL_ENV } from "../../src/experimental/registry.ts";

const BIN: string = join(ROOT, "dist", "zero");
const SKIP: boolean | string = existsSync(BIN) ? false : "dist/zero is missing; run `pnpm run build`";

type Case = { args: readonly string[]; env: Record<string, string> };

const CASES: readonly Case[] = [
  { args: ["--help"], env: {} },
  { args: ["--help", "--json"], env: {} },
  { args: ["--version"], env: {} },
  { args: ["--version", "--json"], env: {} },
  { args: ["bogus"], env: {} },
  { args: ["--experimental"], env: {} },
  { args: ["--experimental=paint"], env: {} },
  { args: ["--experimental=paint", "--help"], env: {} },
  { args: ["--help", "--experimental=paint"], env: {} },
  { args: ["--experimental=paint", "--version"], env: {} },
  { args: ["--experimental=", "--help"], env: {} },
  { args: ["--experimental=echo,"], env: {} },
  { args: ["--help"], env: { [EXPERIMENTAL_ENV]: "" } },
  { args: ["--help", "--json"], env: { [EXPERIMENTAL_ENV]: "  " } },
  { args: ["--version"], env: { [EXPERIMENTAL_ENV]: "paint" } },
  {
    args: [
      "--experimental=prove", "spec-check",
      "--spec", "test/experimental/fixtures/prove/ct_memeq.spec.json",
      "--contract", "test/experimental/fixtures/prove/ct_memeq.contract.json",
    ],
    env: {},
  },
  {
    args: [
      "--experimental=prove", "prove",
      "--hex", "test/experimental/fixtures/prove/ct_memeq.hex",
      "--contract", "test/experimental/fixtures/prove/ct_memeq.contract.json",
      "--spec", "test/experimental/fixtures/prove/ct_memeq.spec.json",
      "--hints", "test/experimental/fixtures/prove/ct_memeq.x86_64.proof.json",
      "--profile", "zerolang-func-v2",
      "--mode", "side-channel",
    ],
    env: {},
  },
  {
    args: [
      "--experimental=prove", "prove",
      "--hex", "test/experimental/fixtures/prove/chacha20_qr.hex",
      "--contract", "test/experimental/fixtures/prove/chacha20_qr.contract.json",
      "--spec", "test/experimental/fixtures/prove/chacha20_qr.spec.json",
      "--profile", "zerolang-func-v2",
      "--mode", "side-channel",
    ],
    env: {},
  },
  {
    args: [
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", "test/experimental/fixtures/prove/ct_memeq8-wasm32.hex",
      "--func", "ct_memeq8",
      "--spec", "test/experimental/fixtures/prove/ct_memeq8-wasm32.spec.json",
      "--mode", "side-channel",
    ],
    env: {},
  },
  {
    args: [
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", "test/experimental/fixtures/prove/ct_memeq-arm64.hex",
      "--contract", "test/experimental/fixtures/prove/ct_memeq-arm64.contract.json",
      "--spec", "test/experimental/fixtures/prove/ct_memeq.spec.json",
      "--hints", "test/experimental/fixtures/prove/ct_memeq-arm64.proof.json",
      "--mode", "side-channel",
    ],
    env: {},
  },
];

type Outcome = { status: number; stdout: string; stderr: string };

function run(file: string, prefix: readonly string[], item: Case): Outcome {
  const result = spawnSync(file, [...prefix, ...item.args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
    env: { ...process.env, ...item.env },
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function describe(item: Case): string {
  const env = Object.keys(item.env).length === 0 ? "" : " with " + Object.keys(item.env).join(",");
  return (item.args.length === 0 ? "(no arguments)" : item.args.join(" ")) + env;
}

test("the source and the binary agree on the experimental flags", { skip: SKIP }, () => {
  for (const item of CASES) {
    const node = run(process.execPath, ["src/cli.ts"], item);
    const shipped = run(BIN, [], item);
    const name = describe(item);

    assert.equal(shipped.status, node.status, name + " status");
    assert.equal(shipped.stdout, node.stdout, name + " stdout");
    assert.equal(shipped.stderr, node.stderr, name + " stderr");
  }
});
