import assert from "node:assert/strict";
import { test } from "node:test";

import { verifyScopedArenaLiveness } from "../src/verify/arena-liveness.ts";

test("verifyScopedArenaLiveness accepts properly scoped allocations, reset-then-realloc, and symmetric branches", () => {
  const res = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 128 },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h1", len: 64 },
    { kind: "arena_write", handle_id: "h1", offset: 0, len: 64 },
    { kind: "arena_read", handle_id: "h1", offset: 32, len: 32 },
    { kind: "arena_reset", arena_id: "a0" },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h2", len: 128 },
    {
      kind: "branch",
      then_ops: [{ kind: "arena_read", handle_id: "h2", offset: 0, len: 16 }],
      else_ops: [{ kind: "arena_write", handle_id: "h2", offset: 16, len: 16 }],
    },
    { kind: "arena_close", arena_id: "a0" },
  ]);
  assert.equal(res.ok, true);
});

test("verifyScopedArenaLiveness negative controls refuse use-after-reset, use-after-close, escape, OOB, conditional reset, and leak", () => {
  const uar = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 64 },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h1", len: 32 },
    { kind: "arena_reset", arena_id: "a0" },
    { kind: "arena_read", handle_id: "h1", offset: 0, len: 8 },
    { kind: "arena_close", arena_id: "a0" },
  ]);
  assert.equal(uar.ok, false);
  if (!uar.ok) assert.equal(uar.code, "arena-use-after-reset");

  const condReset = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 64 },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h1", len: 32 },
    { kind: "branch", then_ops: [{ kind: "arena_reset", arena_id: "a0" }], else_ops: [] },
    { kind: "arena_read", handle_id: "h1", offset: 0, len: 8 },
    { kind: "arena_close", arena_id: "a0" },
  ]);
  assert.equal(condReset.ok, false);
  if (!condReset.ok) assert.equal(condReset.code, "arena-use-after-reset");

  const uac = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 64 },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h1", len: 32 },
    { kind: "arena_close", arena_id: "a0" },
    { kind: "arena_write", handle_id: "h1", offset: 0, len: 4 },
  ]);
  assert.equal(uac.ok, false);
  if (!uac.ok) assert.equal(uac.code, "arena-use-after-close");

  const esc = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 64 },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h1", len: 32 },
    { kind: "arena_return_handle", handle_id: "h1" },
  ]);
  assert.equal(esc.ok, false);
  if (!esc.ok) assert.equal(esc.code, "arena-handle-escape");

  const oob = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 64 },
    { kind: "arena_alloc", arena_id: "a0", handle_id: "h1", len: 16 },
    { kind: "arena_read", handle_id: "h1", offset: 12, len: 8 },
    { kind: "arena_close", arena_id: "a0" },
  ]);
  assert.equal(oob.ok, false);
  if (!oob.ok) assert.equal(oob.code, "arena-subslice-oob");

  const leak = verifyScopedArenaLiveness([
    { kind: "arena_open", arena_id: "a0", capacity: 64 },
  ]);
  assert.equal(leak.ok, false);
  if (!leak.ok) assert.equal(leak.code, "arena-unclosed-leak");
});
