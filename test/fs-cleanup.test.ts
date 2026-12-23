import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  isTransientRemoveError,
  removeDirRecursiveWithRetry,
  removeDirRecursiveWithRetryCustom,
} from "../src/fs-cleanup.ts";

test("isTransientRemoveError matches EPERM, EBUSY, and ENOTEMPTY only", () => {
  assert.equal(isTransientRemoveError(new Error("EPERM: operation not permitted, unlink 'a'")), true);
  assert.equal(isTransientRemoveError(new Error("EBUSY: resource busy or locked, rmdir 'b'")), true);
  assert.equal(isTransientRemoveError(new Error("ENOTEMPTY: directory not empty, rmdir 'c'")), true);
  assert.equal(isTransientRemoveError(new Error("EACCES: permission denied, unlink 'd'")), false);
  assert.equal(isTransientRemoveError(new Error("EINVAL: invalid argument")), false);
  assert.equal(isTransientRemoveError("EBUSY"), true);
  assert.equal(isTransientRemoveError("ENOENT"), false);
});

test("removeDirRecursiveWithRetry removes a nested temp directory and tolerates absent paths", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-fs-cleanup-"));
  const nested = join(dir, "sub", "deep");
  mkdirSync(nested, { recursive: true });
  writeFileSync(join(nested, "data.bin"), Buffer.from([1, 2, 3]));
  assert.equal(existsSync(dir), true);

  removeDirRecursiveWithRetry(dir);
  assert.equal(existsSync(dir), false);

  // Calling again on an already-removed path succeeds with force: true.
  removeDirRecursiveWithRetry(dir);
});

test("removeDirRecursiveWithRetry retries EPERM, EBUSY, and ENOTEMPTY with bounded exponential backoff", () => {
  const errors = [
    new Error("EBUSY: resource busy or locked, rmdir 'tmp'"),
    new Error("EPERM: operation not permitted, unlink 'tmp/a'"),
    new Error("ENOTEMPTY: directory not empty, rmdir 'tmp'"),
  ];
  let attempts = 0;
  const sleeps: number[] = [];

  removeDirRecursiveWithRetryCustom("/fake/tmp", {
    maxRetries: 4,
    baseDelayMs: 5,
    remove: () => {
      const idx = attempts;
      attempts += 1;
      if (idx < errors.length) {
        throw errors[idx];
      }
    },
    sleep: (ms) => {
      sleeps.push(ms);
    },
  });

  assert.equal(attempts, 4);
  assert.deepEqual(sleeps, [5, 10, 20]);
});

test("removeDirRecursiveWithRetry stops and rethrows once retries are exhausted", () => {
  let attempts = 0;
  const sleeps: number[] = [];

  assert.throws(
    () => {
      removeDirRecursiveWithRetryCustom("/fake/stuck", {
        maxRetries: 3,
        baseDelayMs: 2,
        remove: () => {
          attempts += 1;
          throw new Error("EBUSY: resource busy or locked, rmdir '/fake/stuck'");
        },
        sleep: (ms) => {
          sleeps.push(ms);
        },
      });
    },
    /EBUSY/,
  );

  assert.equal(attempts, 4);
  assert.deepEqual(sleeps, [2, 4, 8]);
});

test("removeDirRecursiveWithRetry does not retry non-transient errors", () => {
  let attempts = 0;
  const sleeps: number[] = [];

  assert.throws(
    () => {
      removeDirRecursiveWithRetryCustom("/fake/eacces", {
        maxRetries: 5,
        baseDelayMs: 5,
        remove: () => {
          attempts += 1;
          throw new Error("EACCES: permission denied, unlink '/fake/eacces'");
        },
        sleep: (ms) => {
          sleeps.push(ms);
        },
      });
    },
    /EACCES/,
  );

  assert.equal(attempts, 1);
  assert.deepEqual(sleeps, []);
});
