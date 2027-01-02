import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const ROUTINES = [
  "mutex_try_lock",
  "mutex_unlock",
  "rwlock_try_rdlock",
  "rwlock_try_wrlock",
  "rwlock_unlock",
  "once_begin",
  "sem_try_acquire",
  "sem_release",
  "waitgroup_add",
  "barrier_arrive",
  "condvar_signal",
  "seqlock_step",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

// Historical non-atomic mutex_try_lock & sem_try_acquire bytes (from pre-atomic revision 64cc60e)
// used strictly as a negative control to prove the multithreaded stress harness catches races.
const OLD_NONATOMIC_X64_MUTEX_TRY_LOCK = [
  0x31, 0xc0, 0x48, 0x83, 0x3f, 0x00, 0x75, 0x0c, 0x48, 0xc7, 0x07, 0x01, 0x00, 0x00, 0x00,
  0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
];
const OLD_NONATOMIC_ARM64_MUTEX_TRY_LOCK = [
  0x01, 0x00, 0x40, 0xf9, 0xa1, 0x00, 0x00, 0xb5, 0x22, 0x00, 0x80, 0xd2, 0x02, 0x00, 0x00,
  0xf9, 0x20, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03,
  0x5f, 0xd6,
];

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const cmd = zeroBin ? zeroBin : process.execPath;
  const cmdArgs = zeroBin ? args : [join(ROOT, "src/cli.ts"), ...args];
  const res = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

function loadBytes(routine: (typeof ROUTINES)[number], arch: (typeof ARCHES)[number]): number[] {
  const hex = readFileSync(join(ROOT, "catalog", "sync", `${routine}@0.0.0`, arch, "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `failed to parse ${arch} hex for ${routine}`);
  return [...parsed.bytes];
}

function instantiateWasm(routine: (typeof ROUTINES)[number]): WasmInstanceLike {
  const bytes = loadBytes(routine, "wasm32");
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(new Uint8Array(bytes)));
}

function pack32(lo: number, hi: number): bigint {
  return (BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0);
}

function buildNativeStressC(arch: "x86_64" | "arm64"): string {
  const arrDef = (name: string, bytes: readonly number[]): string =>
    `static const unsigned char ${name}[] = { ${bytes.join(", ")} };`;
  const defs = ROUTINES.map((r) => arrDef(`code_${r}`, loadBytes(r, arch))).join("\n");
  const oldBytes = arch === "x86_64" ? OLD_NONATOMIC_X64_MUTEX_TRY_LOCK : OLD_NONATOMIC_ARM64_MUTEX_TRY_LOCK;
  return `#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <sys/mman.h>
#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#endif

${defs}
${arrDef("code_old_nonatomic_mutex_try_lock", oldBytes)}

typedef uint64_t (*fn1_t)(uint64_t *);
typedef uint64_t (*fn2_t)(uint64_t *, uint64_t);
typedef uint64_t (*fn3_t)(uint64_t *, uint64_t, uint64_t);

static void *map_code(const unsigned char *src, size_t n) {
  int flags = MAP_PRIVATE | MAP_ANON;
#if defined(__APPLE__) && defined(MAP_JIT)
  flags |= MAP_JIT;
#endif
  void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
  if (p == MAP_FAILED) { perror("mmap"); exit(90); }
#if defined(__APPLE__) && defined(__aarch64__)
  pthread_jit_write_protect_np(0);
#endif
  memcpy(p, src, n);
#if defined(__APPLE__) && defined(__aarch64__)
  pthread_jit_write_protect_np(1);
  sys_icache_invalidate(p, n);
#elif defined(__aarch64__)
  __builtin___clear_cache((char *)p, (char *)p + n);
#endif
  return p;
}

static fn1_t f_mutex_try_lock, f_mutex_unlock, f_rw_try_wrlock, f_rw_unlock, f_once_begin, f_old_mutex_try_lock;
static fn2_t f_rw_try_rdlock, f_sem_try_acquire, f_barrier_arrive, f_condvar_signal, f_seqlock_step;
static fn3_t f_sem_release, f_waitgroup_add;

enum { NTHREADS = 4, ITERS = 25000 };

// 1. Negative control: old non-atomic mutex_try_lock MUST race under contention
static _Alignas(64) uint64_t old_mtx = 0;
static volatile uint64_t old_counter = 0;
static int old_in_cs = 0;
static int old_violations = 0;
static int start_flag = 0;

static void *old_mutex_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < 40000; i++) {
    while (!f_old_mutex_try_lock(&old_mtx)) { sched_yield(); }
    int prev = __atomic_fetch_add(&old_in_cs, 1, __ATOMIC_ACQ_REL);
    if (prev != 0) __atomic_fetch_add(&old_violations, 1, __ATOMIC_RELAXED);
    uint64_t c = old_counter;
    old_counter = c + 1;
    __atomic_fetch_sub(&old_in_cs, 1, __ATOMIC_ACQ_REL);
    old_mtx = 0;
  }
  return NULL;
}

// 2. Positive: atomic mutex_try_lock + mutex_unlock
static _Alignas(64) uint64_t new_mtx = 0;
static volatile uint64_t new_counter = 0;
static int new_in_cs = 0;
static int new_violations = 0;

static void *new_mutex_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < ITERS; i++) {
    while (!f_mutex_try_lock(&new_mtx)) {}
    int prev = __atomic_fetch_add(&new_in_cs, 1, __ATOMIC_ACQ_REL);
    if (prev != 0) __atomic_fetch_add(&new_violations, 1, __ATOMIC_RELAXED);
    new_counter = new_counter + 1;
    __atomic_fetch_sub(&new_in_cs, 1, __ATOMIC_ACQ_REL);
    if (f_mutex_unlock(&new_mtx) == 2) __atomic_fetch_add(&new_violations, 1, __ATOMIC_RELAXED);
  }
  return NULL;
}

// 3. Positive: atomic rwlock (2 readers + 2 writers)
static _Alignas(64) uint64_t rw_state = 0;
static volatile uint64_t rw_writes = 0;
static int rw_active_rd = 0, rw_active_wr = 0, rw_violations = 0;

static void *rw_worker(void *arg) {
  int is_writer = (int)(intptr_t)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < ITERS / 2; i++) {
    if (is_writer) {
      while (!f_rw_try_wrlock(&rw_state)) {}
      int w = __atomic_fetch_add(&rw_active_wr, 1, __ATOMIC_ACQ_REL);
      int r = __atomic_load_n(&rw_active_rd, __ATOMIC_ACQUIRE);
      if (w != 0 || r != 0) __atomic_fetch_add(&rw_violations, 1, __ATOMIC_RELAXED);
      rw_writes = rw_writes + 1;
      __atomic_fetch_sub(&rw_active_wr, 1, __ATOMIC_ACQ_REL);
      if (f_rw_unlock(&rw_state) != 2) __atomic_fetch_add(&rw_violations, 1, __ATOMIC_RELAXED);
    } else {
      while (!f_rw_try_rdlock(&rw_state, 64)) {}
      __atomic_fetch_add(&rw_active_rd, 1, __ATOMIC_ACQ_REL);
      if (__atomic_load_n(&rw_active_wr, __ATOMIC_ACQUIRE) != 0) __atomic_fetch_add(&rw_violations, 1, __ATOMIC_RELAXED);
      __atomic_fetch_sub(&rw_active_rd, 1, __ATOMIC_ACQ_REL);
      if (f_rw_unlock(&rw_state) == 3) __atomic_fetch_add(&rw_violations, 1, __ATOMIC_RELAXED);
    }
  }
  return NULL;
}

// 4. Positive: atomic once_begin across 256 words
enum { NONCE = 256 };
static _Alignas(64) uint64_t once_words[NONCE];
static int once_inits[NONCE];

static void *once_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < NONCE; i++) {
    uint64_t act = f_once_begin(&once_words[i]);
    if (act == 1) {
      __atomic_fetch_add(&once_inits[i], 1, __ATOMIC_RELAXED);
      __atomic_store_n(&once_words[i], 2, __ATOMIC_RELEASE);
    }
  }
  return NULL;
}

// 5. Positive: atomic semaphore (max_permits = 2)
static _Alignas(64) uint64_t sem_permits = 2;
static int sem_inflight = 0, sem_violations = 0;

static void *sem_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < ITERS / 2; i++) {
    while (!f_sem_try_acquire(&sem_permits, 1)) {}
    int cur = __atomic_fetch_add(&sem_inflight, 1, __ATOMIC_ACQ_REL) + 1;
    if (cur > 2) __atomic_fetch_add(&sem_violations, 1, __ATOMIC_RELAXED);
    __atomic_fetch_sub(&sem_inflight, 1, __ATOMIC_ACQ_REL);
    if (!f_sem_release(&sem_permits, 1, 2)) __atomic_fetch_add(&sem_violations, 1, __ATOMIC_RELAXED);
  }
  return NULL;
}

// 6. Positive: atomic waitgroup_add
static _Alignas(64) uint64_t wg_cnt = 0;
static int wg_violations = 0;

static void *wg_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < ITERS; i++) {
    if (f_waitgroup_add(&wg_cnt, 1, 0) == 0x7fffffff) __atomic_fetch_add(&wg_violations, 1, __ATOMIC_RELAXED);
    if (f_waitgroup_add(&wg_cnt, 1, 1) == 0x7fffffff) __atomic_fetch_add(&wg_violations, 1, __ATOMIC_RELAXED);
  }
  return NULL;
}

// 7. Positive: atomic cyclic barrier_arrive (single-word packed u64)
static _Alignas(64) uint64_t bar_hdr = 0;
static uint64_t bar_leaders = 0;
static int bar_violations = 0;
enum { BAR_ROUNDS = 2000 };

static void *bar_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (uint64_t ep = 0; ep < BAR_ROUNDS; ep++) {
    uint64_t role = f_barrier_arrive(&bar_hdr, NTHREADS);
    if (role == 2) __atomic_fetch_add(&bar_leaders, 1, __ATOMIC_RELAXED);
    else if (role != 1) __atomic_fetch_add(&bar_violations, 1, __ATOMIC_RELAXED);
    while ((__atomic_load_n(&bar_hdr, __ATOMIC_ACQUIRE) >> 32) <= ep) {}
  }
  return NULL;
}

// 8. Positive: atomic condvar_signal (single-word packed u64)
static _Alignas(64) uint64_t cv_hdr = ((uint64_t)(NTHREADS * 10000) << 32);
static uint64_t cv_total_woken = 0;

static void *cv_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < 10000; i++) {
    __atomic_fetch_add(&cv_total_woken, f_condvar_signal(&cv_hdr, 0), __ATOMIC_RELAXED);
  }
  return NULL;
}

// 9. Positive: atomic seqlock_step
static _Alignas(64) uint64_t sl_seq = 0;
static volatile uint64_t sl_writes = 0;
static int sl_in_wr = 0, sl_violations = 0;

static void *sl_worker(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE)) {}
  for (int i = 0; i < ITERS / 2; i++) {
    while (!f_seqlock_step(&sl_seq, 1)) {}
    int prev = __atomic_fetch_add(&sl_in_wr, 1, __ATOMIC_ACQ_REL);
    if (prev != 0) __atomic_fetch_add(&sl_violations, 1, __ATOMIC_RELAXED);
    sl_writes = sl_writes + 1;
    __atomic_fetch_sub(&sl_in_wr, 1, __ATOMIC_ACQ_REL);
    if (!f_seqlock_step(&sl_seq, 0)) __atomic_fetch_add(&sl_violations, 1, __ATOMIC_RELAXED);
  }
  return NULL;
}

static void run_group(void *(*fn)(void *), int pass_idx) {
  pthread_t ts[NTHREADS];
  __atomic_store_n(&start_flag, 0, __ATOMIC_RELEASE);
  for (int i = 0; i < NTHREADS; i++) pthread_create(&ts[i], NULL, fn, (void *)(intptr_t)(pass_idx ? (i & 1) : i));
  __atomic_store_n(&start_flag, 1, __ATOMIC_RELEASE);
  for (int i = 0; i < NTHREADS; i++) pthread_join(ts[i], NULL);
}

static long available_cpus(void) {
#if defined(__linux__)
  cpu_set_t set;
  CPU_ZERO(&set);
  if (sched_getaffinity(0, sizeof(set), &set) == 0) {
    int count = CPU_COUNT(&set);
    if (count > 0) return (long)count;
  } else if (errno == EINVAL) {
    for (int n = 2048; n <= 65536; n *= 2) {
      cpu_set_t *dyn = CPU_ALLOC((size_t)n);
      if (dyn == NULL) break;
      size_t sz = CPU_ALLOC_SIZE((size_t)n);
      CPU_ZERO_S(sz, dyn);
      int rc = sched_getaffinity(0, sz, dyn);
      if (rc == 0) {
        int count = CPU_COUNT_S(sz, dyn);
        CPU_FREE(dyn);
        if (count > 0) return (long)count;
        break;
      }
      int err = errno;
      CPU_FREE(dyn);
      if (err != EINVAL) break;
    }
  }
#endif
  long n = sysconf(_SC_NPROCESSORS_ONLN);
  return n > 0 ? n : 1;
}

int main(int argc, char **argv) {
  f_mutex_try_lock = (fn1_t)map_code(code_mutex_try_lock, sizeof(code_mutex_try_lock));
  f_mutex_unlock = (fn1_t)map_code(code_mutex_unlock, sizeof(code_mutex_unlock));
  f_rw_try_rdlock = (fn2_t)map_code(code_rwlock_try_rdlock, sizeof(code_rwlock_try_rdlock));
  f_rw_try_wrlock = (fn1_t)map_code(code_rwlock_try_wrlock, sizeof(code_rwlock_try_wrlock));
  f_rw_unlock = (fn1_t)map_code(code_rwlock_unlock, sizeof(code_rwlock_unlock));
  f_once_begin = (fn1_t)map_code(code_once_begin, sizeof(code_once_begin));
  f_sem_try_acquire = (fn2_t)map_code(code_sem_try_acquire, sizeof(code_sem_try_acquire));
  f_sem_release = (fn3_t)map_code(code_sem_release, sizeof(code_sem_release));
  f_waitgroup_add = (fn3_t)map_code(code_waitgroup_add, sizeof(code_waitgroup_add));
  f_barrier_arrive = (fn2_t)map_code(code_barrier_arrive, sizeof(code_barrier_arrive));
  f_condvar_signal = (fn2_t)map_code(code_condvar_signal, sizeof(code_condvar_signal));
  f_seqlock_step = (fn2_t)map_code(code_seqlock_step, sizeof(code_seqlock_step));
  f_old_mutex_try_lock = (fn1_t)map_code(code_old_nonatomic_mutex_try_lock, sizeof(code_old_nonatomic_mutex_try_lock));

  // Negative control: on multi-CPU runners (>= 2 CPUs available to this process), old non-atomic code MUST race.
  // On single-CPU runners (including CPU affinity or cgroup quota restrictions), OS threads cannot execute
  // concurrently so skip the negative-control assertion instead of flaking when every atomic routine is correct.
  long ncpus = available_cpus();
  if (argc > 1) {
    char *end = NULL;
    long hint = strtol(argv[1], &end, 10);
    if (end != argv[1] && *end == '\\0' && hint > 0 && hint < ncpus) {
      ncpus = hint;
    }
  }
  if (ncpus >= 2) {
    int old_raced = 0;
    for (int attempt = 0; attempt < 3 && !old_raced; attempt++) {
      old_mtx = 0;
      old_counter = 0;
      __atomic_store_n(&old_in_cs, 0, __ATOMIC_RELEASE);
      __atomic_store_n(&old_violations, 0, __ATOMIC_RELEASE);
      run_group(old_mutex_worker, 0);
      old_raced = (old_violations > 0) || (old_counter != (uint64_t)NTHREADS * 40000ULL);
    }
    printf("OLD_NONATOMIC: ncpus=%ld counter=%llu/%llu violations=%d raced=%d\\n",
           ncpus, (unsigned long long)old_counter, (unsigned long long)(NTHREADS * 40000ULL), (int)old_violations, old_raced);
    if (!old_raced) { fprintf(stderr, "FAIL: old non-atomic mutex did not race on %ld CPUs!\\n", ncpus); return 10; }
  } else {
    printf("OLD_NONATOMIC: ncpus=%ld skipped_single_cpu=1\\n", ncpus);
  }

  // Positive tests for all 12 new atomic routines
  run_group(new_mutex_worker, 0);
  if (new_violations != 0 || new_counter != (uint64_t)NTHREADS * ITERS || new_mtx != 0) {
    fprintf(stderr, "FAIL mutex: v=%d c=%llu s=%llu\\n", (int)new_violations, (unsigned long long)new_counter, (unsigned long long)new_mtx);
    return 11;
  }

  run_group(rw_worker, 1);
  if (rw_violations != 0 || rw_writes != (uint64_t)(NTHREADS / 2) * (ITERS / 2) || rw_state != 0) {
    fprintf(stderr, "FAIL rwlock: v=%d w=%llu s=%llu\\n", (int)rw_violations, (unsigned long long)rw_writes, (unsigned long long)rw_state);
    return 12;
  }

  run_group(once_worker, 0);
  for (int i = 0; i < NONCE; i++) {
    if (once_inits[i] != 1 || once_words[i] != 2) {
      fprintf(stderr, "FAIL once[%d]: inits=%d state=%llu\\n", i, (int)once_inits[i], (unsigned long long)once_words[i]);
      return 13;
    }
  }

  run_group(sem_worker, 0);
  if (sem_violations != 0 || sem_permits != 2) {
    fprintf(stderr, "FAIL sem: v=%d permits=%llu\\n", (int)sem_violations, (unsigned long long)sem_permits);
    return 14;
  }

  run_group(wg_worker, 0);
  if (wg_violations != 0 || wg_cnt != 0) {
    fprintf(stderr, "FAIL waitgroup: v=%d cnt=%llu\\n", (int)wg_violations, (unsigned long long)wg_cnt);
    return 15;
  }

  run_group(bar_worker, 0);
  if (bar_violations != 0 || bar_leaders != BAR_ROUNDS || (bar_hdr >> 32) != BAR_ROUNDS || (bar_hdr & 0xffffffffULL) != 0) {
    fprintf(stderr, "FAIL barrier: v=%d leaders=%llu hdr=%llx\\n", (int)bar_violations, (unsigned long long)bar_leaders, (unsigned long long)bar_hdr);
    return 16;
  }

  run_group(cv_worker, 0);
  if (cv_total_woken != (uint64_t)NTHREADS * 10000ULL || (cv_hdr >> 32) != 0 || (cv_hdr & 0xffffffffULL) != (uint64_t)NTHREADS * 10000ULL) {
    fprintf(stderr, "FAIL condvar: woken=%llu hdr=%llx\\n", (unsigned long long)cv_total_woken, (unsigned long long)cv_hdr);
    return 17;
  }

  run_group(sl_worker, 0);
  if (sl_violations != 0 || sl_writes != (uint64_t)NTHREADS * (ITERS / 2) || sl_seq != (uint64_t)NTHREADS * ITERS) {
    fprintf(stderr, "FAIL seqlock: v=%d writes=%llu seq=%llu\\n", (int)sl_violations, (unsigned long long)sl_writes, (unsigned long long)sl_seq);
    return 18;
  }

  printf("ALL_12_ATOMIC_SYNC_STRESS_PASSED\\n");
  return 0;
}
`;
}

describe("catalog/sync stdlib area (Area 24: atomic native mutex, rwlock, once, semaphore, waitgroup, barrier, condvar, seqlock)", () => {
  it("validates, verifies, and executes all public cases across x86_64, arm64, and wasm32", () => {
    for (const routine of ROUTINES) {
      const base = join("catalog", "sync", `${routine}@0.0.0`);
      const val = runCli(["catalog", "validate", "--dir", base, "--json"]);
      assert.equal(val.status, 0, `catalog validate failed for ${routine}: ${val.stdout}${val.stderr}`);
      const valJson = JSON.parse(val.stdout) as { ok: boolean };
      assert.equal(valJson.ok, true);

      for (const arch of ARCHES) {
        const ver = runCli(["catalog", "verify", "--dir", join(base, arch), "--json"]);
        assert.equal(ver.status, 0, `catalog verify failed for ${routine}/${arch}: ${ver.stdout}${ver.stderr}`);
        const verJson = JSON.parse(ver.stdout) as {
          ok: boolean;
          cases?: { executed: number; skipped: number; failed: number };
        };
        assert.equal(verJson.ok, true, `catalog verify returned ok=false for ${routine}/${arch}`);
        assert.equal(verJson.cases?.failed ?? 0, 0, `failed cases for ${routine}/${arch}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.ok((verJson.cases?.executed ?? 0) > 0, `expected executed cases for ${routine}/${arch}`);
          assert.equal(verJson.cases?.skipped ?? 0, 0, `expected zero skipped cases for ${routine}/${arch}`);
        }
      }
    }
  });

  it("exercises full state-machine protocols across all 12 unshared wasm32 synchronization primitives", () => {
    const ml = instantiateWasm("mutex_try_lock");
    const mu = instantiateWasm("mutex_unlock");
    const mlU64 = new BigUint64Array((ml.exports.memory as WasmMemoryLike).buffer);
    const muU64 = new BigUint64Array((mu.exports.memory as WasmMemoryLike).buffer);
    const tryLock = ml.exports.mutex_try_lock as (p: number) => number;
    const unlock = mu.exports.mutex_unlock as (p: number) => number;
    assert.equal(tryLock(0), 1);
    assert.equal(mlU64[0], 1n);
    assert.equal(tryLock(0), 0);
    muU64[0] = 2n;
    assert.equal(unlock(0), 1);
    assert.equal(muU64[0], 0n);
    assert.equal(unlock(0), 2);

    const rdl = instantiateWasm("rwlock_try_rdlock");
    const wrl = instantiateWasm("rwlock_try_wrlock");
    const rwu = instantiateWasm("rwlock_unlock");
    const rdlU64 = new BigUint64Array((rdl.exports.memory as WasmMemoryLike).buffer);
    const wrlU64 = new BigUint64Array((wrl.exports.memory as WasmMemoryLike).buffer);
    const rwuU64 = new BigUint64Array((rwu.exports.memory as WasmMemoryLike).buffer);
    const tryRd = rdl.exports.rwlock_try_rdlock as (p: number, mx: number) => number;
    const tryWr = wrl.exports.rwlock_try_wrlock as (p: number) => number;
    const rwUnlock = rwu.exports.rwlock_unlock as (p: number) => number;
    assert.equal(tryRd(0, 2), 1);
    assert.equal(tryRd(0, 2), 1);
    assert.equal(tryRd(0, 2), 0);
    wrlU64[0] = rdlU64[0]!;
    assert.equal(tryWr(0), 0);
    rwuU64[0] = rdlU64[0]!;
    assert.equal(rwUnlock(0), 0);
    assert.equal(rwUnlock(0), 1);
    wrlU64[0] = rwuU64[0]!;
    assert.equal(tryWr(0), 1);
    assert.equal(wrlU64[0], 0x40000000n);
    rwuU64[0] = wrlU64[0]!;
    assert.equal(rwUnlock(0), 2);

    const oc = instantiateWasm("once_begin");
    const ocU64 = new BigUint64Array((oc.exports.memory as WasmMemoryLike).buffer);
    const onceBegin = oc.exports.once_begin as (p: number) => number;
    assert.equal(onceBegin(0), 1);
    assert.equal(onceBegin(0), 2);
    ocU64[0] = 2n;
    assert.equal(onceBegin(0), 0);

    const sa = instantiateWasm("sem_try_acquire");
    const sr = instantiateWasm("sem_release");
    const saU64 = new BigUint64Array((sa.exports.memory as WasmMemoryLike).buffer);
    const srU64 = new BigUint64Array((sr.exports.memory as WasmMemoryLike).buffer);
    const semAcq = sa.exports.sem_try_acquire as (p: number, c: bigint) => number;
    const semRel = sr.exports.sem_release as (p: number, c: bigint, m: bigint) => number;
    assert.equal(semRel(0, 4n, 4n), 1);
    assert.equal(semRel(0, 1n, 4n), 0);
    saU64[0] = srU64[0]!;
    assert.equal(semAcq(0, 3n), 1);
    assert.equal(semAcq(0, 2n), 0);
    assert.equal(semAcq(0, 1n), 1);
    assert.equal(saU64[0], 0n);

    const wg = instantiateWasm("waitgroup_add");
    const wgAdd = wg.exports.waitgroup_add as (p: number, d: number, done: number) => number;
    assert.equal(wgAdd(0, 3, 0), 3);
    assert.equal(wgAdd(0, 1, 1), 2);
    assert.equal(wgAdd(0, 2, 1), 0);
    assert.equal(wgAdd(0, 1, 1), 0x7fffffff);

    const br = instantiateWasm("barrier_arrive");
    const brU64 = new BigUint64Array((br.exports.memory as WasmMemoryLike).buffer);
    const arrive = br.exports.barrier_arrive as (p: number, parties: number) => number;
    assert.equal(arrive(0, 3), 1);
    assert.equal(arrive(0, 3), 1);
    assert.equal(arrive(0, 3), 2);
    assert.equal(brU64[0], pack32(0, 1));
    assert.equal(arrive(0, 3), 1);
    assert.equal(brU64[0], pack32(1, 1));

    const cv = instantiateWasm("condvar_signal");
    const cvU64 = new BigUint64Array((cv.exports.memory as WasmMemoryLike).buffer);
    const signal = cv.exports.condvar_signal as (p: number, bc: number) => bigint;
    cvU64[0] = pack32(7, 5);
    assert.equal(signal(0, 0), 1n);
    assert.equal(cvU64[0], pack32(8, 4));
    assert.equal(signal(0, 1), 4n);
    assert.equal(cvU64[0], pack32(9, 0));
    assert.equal(signal(0, 1), 0n);

    const sl = instantiateWasm("seqlock_step");
    const slU64 = new BigUint64Array((sl.exports.memory as WasmMemoryLike).buffer);
    const seqStep = sl.exports.seqlock_step as (p: number, wb: number) => number;
    assert.equal(seqStep(0, 0), 0);
    assert.equal(seqStep(0, 1), 1);
    assert.equal(seqStep(0, 1), 0);
    assert.equal(seqStep(0, 2), 0);
    assert.equal(seqStep(0, 0), 1);
    assert.equal(slU64[0], 2n);
    assert.equal(seqStep(0, 2), 1);
    assert.equal(slU64[0], 3n);
  });

  it("stress-tests all 12 native atomic sync routines under real OS pthreads and catches races on the old non-atomic code", () => {
    const hostArch = process.arch === "x64" ? "x86_64" : process.arch === "arm64" ? "arm64" : null;
    if (hostArch === null || (process.platform !== "linux" && process.platform !== "darwin")) return;
    const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
    if (cc.status !== 0) return;
    const tmp = mkdtempSync(join(tmpdir(), "sync-mt-stress-"));
    try {
      const cPath = join(tmp, "stress.c");
      const binPath = join(tmp, "stress");
      writeFileSync(cPath, buildNativeStressC(hostArch));
      const build = spawnSync("clang", ["-O2", "-pthread", cPath, "-o", binPath], { encoding: "utf8" });
      assert.equal(build.status, 0, `clang failed: ${build.stderr}`);
      const availCpus = availableParallelism();
      const run = spawnSync(binPath, [String(availCpus)], { encoding: "utf8", timeout: 60000 });
      assert.equal(run.status, 0, `native ${hostArch} multithreaded stress failed:\n${run.stdout}\n${run.stderr}`);
      if (availCpus >= 2) {
        assert.ok(run.stdout.includes("raced=1"), `expected old non-atomic mutex to fail under contention:\n${run.stdout}`);
      } else {
        assert.ok(
          run.stdout.includes("raced=1") || run.stdout.includes("skipped_single_cpu=1"),
          `expected negative-control status line:\n${run.stdout}`,
        );
      }
      assert.ok(run.stdout.includes("ALL_12_ATOMIC_SYNC_STRESS_PASSED"), `missing pass sentinel:\n${run.stdout}`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("classifies +atomic native catalog/sync bundles cleanly in qualifyCatalog with zero unqualified bundles", () => {
    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true);
    assert.equal(qual.unqualified, 0);
    const byId = new Map(qual.entries.map((e) => [e.id, e]));
    for (const routine of ROUTINES) {
      assert.equal(byId.get(`sync/${routine}`)?.reason_code, "catalog-atomic-profile");
      assert.equal(byId.get(`sync-arm64/${routine}`)?.reason_code, "catalog-atomic-profile");
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "sync-tamper-"));
    try {
      const dst = join(tmp, "mutex_try_lock@0.0.0");
      cpSync(join(ROOT, "catalog/sync/mutex_try_lock@0.0.0"), dst, { recursive: true });
      const hexPath = join(dst, "x86_64/code.hex");
      writeFileSync(hexPath, readFileSync(hexPath, "utf8").replace("b8 01 00 00 00", "b8 02 00 00 00"));
      const val = runCli(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(val.status, 0, "tampered bundle must fail catalog validate");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 12 unshared wasm32 catalog/sync bundles live with Z3 when available", () => {
    const probe = spawnSync("z3", ["--version"], { encoding: "utf8" });
    if (probe.status !== 0) return;
    for (const routine of ROUTINES) {
      const dir = join(ROOT, "catalog/sync", `${routine}@0.0.0`);
      const res = runCli([
        "prove",
        "--target",
        "wasm32",
        "--hex",
        join(dir, "wasm32", "code.hex"),
        "--spec",
        join(dir, "wasm32", "spec.json"),
        "--func",
        routine,
        "--rlimit",
        "100000000",
        "--timeout-ms",
        "60000",
        "--no-cache",
        "--json",
      ]);
      assert.equal(res.status, 0, `prove failed for ${routine}/wasm32: ${res.stdout}${res.stderr}`);
      const j = JSON.parse(res.stdout) as { verdict?: string };
      assert.equal(j.verdict, "PROVED", `expected PROVED for ${routine}/wasm32, got ${String(j.verdict)}`);
    }
  });
});
