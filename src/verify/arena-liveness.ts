/**
 * Scoped intra-arena lifetime & sub-allocation liveness verifier (`P4.1`).
 *
 * Statically verifies scoped arena operations across straight-line and branching control flow:
 *   - `arena_open(arena_id, capacity)`
 *   - `arena_alloc(arena_id, handle_id, len)`
 *   - `arena_read(handle_id, offset, len)` / `arena_write(handle_id, offset, len)`
 *   - `arena_reset(arena_id)` (bumps epoch, invalidating all prior sub-allocation handles!)
 *   - `arena_close(arena_id)` (closes arena, invalidating all handles)
 *   - `arena_return_handle(handle_id)` (refused if handle points into any scoped arena)
 *   - `branch(then_ops, else_ops)` (verifies both paths and joins conservatively by intersection)
 *
 * Refuses use-after-reset, use-after-close, out-of-bounds sub-slice access, capacity overflow,
 * double-open/double-close, arena handle escape, and unclosed arenas at scope exit.
 */

export type ArenaOp =
  | { readonly kind: "arena_open"; readonly arena_id: string; readonly capacity: number }
  | { readonly kind: "arena_alloc"; readonly arena_id: string; readonly handle_id: string; readonly len: number }
  | { readonly kind: "arena_read"; readonly handle_id: string; readonly offset: number; readonly len: number }
  | { readonly kind: "arena_write"; readonly handle_id: string; readonly offset: number; readonly len: number }
  | { readonly kind: "arena_reset"; readonly arena_id: string }
  | { readonly kind: "arena_close"; readonly arena_id: string }
  | { readonly kind: "arena_return_handle"; readonly handle_id: string }
  | { readonly kind: "branch"; readonly then_ops: readonly ArenaOp[]; readonly else_ops: readonly ArenaOp[] };

export type ArenaLivenessErrorCode =
  | "arena-invalid-arg"
  | "arena-double-open"
  | "arena-unknown-or-closed"
  | "arena-capacity-overflow"
  | "arena-unknown-handle"
  | "arena-use-after-reset"
  | "arena-use-after-close"
  | "arena-subslice-oob"
  | "arena-handle-escape"
  | "arena-unclosed-leak";

export type ArenaLivenessResult =
  | { readonly ok: true; readonly ops_checked: number }
  | { readonly ok: false; readonly code: ArenaLivenessErrorCode; readonly message: string };

type ArenaState = {
  readonly open: boolean;
  readonly epoch: number;
  readonly capacity: number;
  readonly used: number;
};

type HandleState = {
  readonly arena_id: string;
  readonly epoch: number;
  readonly len: number;
};

type Env = {
  readonly arenas: Map<string, ArenaState>;
  readonly handles: Map<string, HandleState>;
};

function cloneEnv(env: Env): Env {
  return {
    arenas: new Map(env.arenas),
    handles: new Map(env.handles),
  };
}

function joinEnvs(a: Env, b: Env): Env {
  const arenas = new Map<string, ArenaState>();
  const allArenaIds = new Set<string>([...a.arenas.keys(), ...b.arenas.keys()]);
  for (const id of allArenaIds) {
    const sa = a.arenas.get(id);
    const sb = b.arenas.get(id);
    if (sa !== undefined && sb !== undefined) {
      const open = sa.open && sb.open;
      const epoch = sa.epoch === sb.epoch ? sa.epoch : Math.max(sa.epoch, sb.epoch) + 1;
      arenas.set(id, {
        open,
        epoch,
        capacity: Math.min(sa.capacity, sb.capacity),
        used: Math.max(sa.used, sb.used),
      });
    } else {
      // Preserve closed arena epoch high-water mark so future re-opens never reuse an epoch.
      const present = sa ?? sb!;
      arenas.set(id, { open: false, epoch: present.epoch + 1, capacity: present.capacity, used: 0 });
    }
  }

  const handles = new Map<string, HandleState>();
  for (const [hid, ha] of a.handles.entries()) {
    const hb = b.handles.get(hid);
    if (hb !== undefined && ha.arena_id === hb.arena_id && ha.epoch === hb.epoch && ha.len === hb.len) {
      handles.set(hid, ha);
    }
  }
  return { arenas, handles };
}

function isPosInt(n: number): boolean {
  return Number.isSafeInteger(n) && n > 0;
}

function isNonNegInt(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0;
}

function checkOps(
  ops: readonly ArenaOp[],
  env: Env,
  depth: number,
):
  | { readonly ok: true; readonly env: Env; readonly count: number }
  | { readonly ok: false; readonly code: ArenaLivenessErrorCode; readonly message: string } {
  if (depth > 64) {
    return { ok: false, code: "arena-invalid-arg", message: "branch nesting exceeds maximum depth 64" };
  }
  let cur = env;
  let count = 0;

  for (let i = 0; i < ops.length; i++) {
    const op = ops[i]!;
    count += 1;

    if (op.kind === "arena_open") {
      if (op.arena_id.trim().length === 0 || !isPosInt(op.capacity)) {
        return { ok: false, code: "arena-invalid-arg", message: "arena_open requires non-empty arena_id and positive capacity" };
      }
      const prev = cur.arenas.get(op.arena_id);
      if (prev !== undefined && prev.open) {
        return { ok: false, code: "arena-double-open", message: `arena '${op.arena_id}' is already open` };
      }
      const nextEpoch = prev !== undefined ? prev.epoch + 1 : 1;
      cur.arenas.set(op.arena_id, { open: true, epoch: nextEpoch, capacity: op.capacity, used: 0 });
    } else if (op.kind === "arena_alloc") {
      if (op.handle_id.trim().length === 0 || !isPosInt(op.len)) {
        return { ok: false, code: "arena-invalid-arg", message: "arena_alloc requires non-empty handle_id and positive len" };
      }
      const ar = cur.arenas.get(op.arena_id);
      if (ar === undefined || !ar.open) {
        return { ok: false, code: "arena-unknown-or-closed", message: `arena '${op.arena_id}' is not open for allocation` };
      }
      if (op.len > ar.capacity - ar.used) {
        return {
          ok: false,
          code: "arena-capacity-overflow",
          message: `arena '${op.arena_id}' capacity ${String(ar.capacity)} exceeded (used ${String(ar.used)} + ${String(op.len)})`,
        };
      }
      cur.arenas.set(op.arena_id, { ...ar, used: ar.used + op.len });
      cur.handles.set(op.handle_id, { arena_id: op.arena_id, epoch: ar.epoch, len: op.len });
    } else if (op.kind === "arena_read" || op.kind === "arena_write") {
      if (!isNonNegInt(op.offset) || !isPosInt(op.len)) {
        return { ok: false, code: "arena-invalid-arg", message: `${op.kind} requires non-negative offset and positive len` };
      }
      const h = cur.handles.get(op.handle_id);
      if (h === undefined) {
        return { ok: false, code: "arena-unknown-handle", message: `unknown arena handle '${op.handle_id}'` };
      }
      const ar = cur.arenas.get(h.arena_id);
      if (ar === undefined || !ar.open) {
        return { ok: false, code: "arena-use-after-close", message: `handle '${op.handle_id}' accessed after arena '${h.arena_id}' closed` };
      }
      if (h.epoch !== ar.epoch) {
        return { ok: false, code: "arena-use-after-reset", message: `handle '${op.handle_id}' accessed after arena '${h.arena_id}' reset` };
      }
      if (op.offset > h.len || op.len > h.len - op.offset) {
        return {
          ok: false,
          code: "arena-subslice-oob",
          message: `handle '${op.handle_id}' access [${String(op.offset)}, +${String(op.len)}) exceeds allocation len ${String(h.len)}`,
        };
      }
    } else if (op.kind === "arena_reset") {
      const ar = cur.arenas.get(op.arena_id);
      if (ar === undefined || !ar.open) {
        return { ok: false, code: "arena-unknown-or-closed", message: `cannot reset non-open arena '${op.arena_id}'` };
      }
      cur.arenas.set(op.arena_id, { ...ar, epoch: ar.epoch + 1, used: 0 });
    } else if (op.kind === "arena_close") {
      const ar = cur.arenas.get(op.arena_id);
      if (ar === undefined || !ar.open) {
        return { ok: false, code: "arena-unknown-or-closed", message: `cannot close non-open arena '${op.arena_id}'` };
      }
      cur.arenas.set(op.arena_id, { ...ar, open: false, epoch: ar.epoch + 1, used: 0 });
    } else if (op.kind === "arena_return_handle") {
      const h = cur.handles.get(op.handle_id);
      if (h !== undefined) {
        return {
          ok: false,
          code: "arena-handle-escape",
          message: `scoped arena handle '${op.handle_id}' (from '${h.arena_id}') cannot escape enclosing scope`,
        };
      }
      return { ok: false, code: "arena-unknown-handle", message: `unknown handle '${op.handle_id}' in return` };
    } else if (op.kind === "branch") {
      const tRes = checkOps(op.then_ops, cloneEnv(cur), depth + 1);
      if (!tRes.ok) return tRes;
      const eRes = checkOps(op.else_ops, cloneEnv(cur), depth + 1);
      if (!eRes.ok) return eRes;
      count += tRes.count + eRes.count;
      const branchArenaIds = new Set<string>([...tRes.env.arenas.keys(), ...eRes.env.arenas.keys()]);
      for (const id of branchArenaIds) {
        const ta = tRes.env.arenas.get(id);
        const ea = eRes.env.arenas.get(id);
        const tOpen = ta !== undefined && ta.open;
        const eOpen = ea !== undefined && ea.open;
        if (tOpen !== eOpen) {
          return {
            ok: false,
            code: "arena-unclosed-leak",
            message: `arena '${id}' has asymmetric open/close state across branch arms`,
          };
        }
      }
      cur = joinEnvs(tRes.env, eRes.env);
    }
  }

  return { ok: true, env: cur, count };
}

export function verifyScopedArenaLiveness(ops: readonly ArenaOp[]): ArenaLivenessResult {
  const res = checkOps(ops, { arenas: new Map(), handles: new Map() }, 0);
  if (!res.ok) return res;

  for (const [id, ar] of res.env.arenas.entries()) {
    if (ar.open) {
      return { ok: false, code: "arena-unclosed-leak", message: `arena '${id}' was not closed before scope exit` };
    }
  }
  return { ok: true, ops_checked: res.count };
}
