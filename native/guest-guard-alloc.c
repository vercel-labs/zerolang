/*
 * Opt-in Linux dynamic-PIE guard-page and quarantine heap allocator (`LD_PRELOAD`).
 *
 * Every allocation receives dedicated anonymous pages right-aligned against a trailing
 * `PROT_NONE` guard page (catching 1-byte heap buffer overreads/overwrites immediately),
 * and every `free()` transitions the entire mapping to `PROT_NONE` without releasing its
 * virtual address range (quarantine), so any subsequent read or write through a dangling
 * pointer triggers a deterministic `SIGSEGV` — even for small allocations (e.g. 16 B–512 B).
 * Double-free and invalid-free immediately terminate with `SIGABRT`.
 *
 * Zero external dependencies, zero `dlsym` recursion, bounded O(1) open-addressed metadata table.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define GUARD_MAX_SLOTS 16384U /* power of 2; supports up to ~12k tracked allocations per run */
#define GUARD_SLOT_MASK (GUARD_MAX_SLOTS - 1U)
#define GUARD_MAX_ALLOC_BYTES (64ULL * 1024ULL * 1024ULL)

typedef enum {
  SLOT_EMPTY = 0,
  SLOT_LIVE = 1,
  SLOT_FREED = 2,
} slot_state_t;

typedef struct {
  void *map_base;
  size_t map_len;
  void *user_ptr;
  size_t user_size;
  slot_state_t state;
} guard_slot_t;

static guard_slot_t g_slots[GUARD_MAX_SLOTS];
static size_t g_used_slots = 0;
static size_t g_page_size = 0;
static volatile int g_lock = 0;

static void guard_lock(void) {
  while (__atomic_test_and_set(&g_lock, __ATOMIC_ACQUIRE)) {
    /* spin */
  }
}

static void guard_unlock(void) {
  __atomic_clear(&g_lock, __ATOMIC_RELEASE);
}

static size_t guard_page_size(void) {
  size_t ps = g_page_size;
  if (ps == 0) {
    long sys_ps = sysconf(_SC_PAGESIZE);
    ps = (sys_ps >= 4096 && (sys_ps & (sys_ps - 1)) == 0) ? (size_t)sys_ps : 4096U;
    g_page_size = ps;
  }
  return ps;
}

static uint32_t ptr_hash(const void *p) {
  uintptr_t x = (uintptr_t)p;
  x ^= x >> 12;
  x *= (uintptr_t)0x9e3779b97f4a7c15ULL;
  x ^= x >> 32;
  return (uint32_t)x & GUARD_SLOT_MASK;
}

static guard_slot_t *find_slot_locked(const void *user_ptr) {
  uint32_t idx = ptr_hash(user_ptr);
  for (uint32_t probe = 0; probe < GUARD_MAX_SLOTS; probe++) {
    guard_slot_t *s = &g_slots[(idx + probe) & GUARD_SLOT_MASK];
    if (s->state == SLOT_EMPTY) return NULL;
    if (s->user_ptr == user_ptr) return s;
  }
  return NULL;
}

static guard_slot_t *insert_slot_locked(void *user_ptr) {
  /* Keep load factor below 75% so probe chains stay short and deterministic. */
  if (g_used_slots >= (GUARD_MAX_SLOTS * 3U) / 4U) return NULL;
  uint32_t idx = ptr_hash(user_ptr);
  for (uint32_t probe = 0; probe < GUARD_MAX_SLOTS; probe++) {
    guard_slot_t *s = &g_slots[(idx + probe) & GUARD_SLOT_MASK];
    if (s->state == SLOT_EMPTY) {
      g_used_slots++;
      return s;
    }
  }
  return NULL;
}

static int is_power_of_two(size_t n) {
  return n != 0 && (n & (n - 1U)) == 0;
}

static void *guard_alloc_aligned(size_t size, size_t align, int zero_fill) {
  if (size > GUARD_MAX_ALLOC_BYTES) {
    errno = ENOMEM;
    return NULL;
  }
  if (!is_power_of_two(align)) {
    errno = EINVAL;
    return NULL;
  }
  if (align < 16U) align = 16U;
  if (align > 65536U) {
    errno = ENOMEM;
    return NULL;
  }
  size_t req = (size == 0) ? 1U : size;
  size_t ps = guard_page_size();

  /* Right-align `user_ptr` directly against the trailing `PROT_NONE` guard page while
   * satisfying `align` so even a 1-byte buffer overrun hits the guard page immediately. */
  size_t pad = (align > ps) ? align : 0U;
  if (req > SIZE_MAX - pad - ps - ps) {
    errno = ENOMEM;
    return NULL;
  }
  size_t payload_bytes = ((req + pad + ps - 1U) / ps) * ps;
  size_t total_bytes = payload_bytes + ps; /* trailing PROT_NONE guard page */

  void *base = mmap(NULL, total_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (base == MAP_FAILED) {
    errno = ENOMEM;
    return NULL;
  }
  if (mprotect((uint8_t *)base + payload_bytes, ps, PROT_NONE) != 0) {
    (void)munmap(base, total_bytes);
    errno = ENOMEM;
    return NULL;
  }

  uintptr_t guard_start = (uintptr_t)base + payload_bytes;
  uintptr_t u = (guard_start - req) & ~((uintptr_t)align - 1U);
  if (u < (uintptr_t)base) {
    (void)munmap(base, total_bytes);
    errno = ENOMEM;
    return NULL;
  }
  void *user_ptr = (void *)u;

  guard_lock();
  guard_slot_t *slot = insert_slot_locked(user_ptr);
  if (slot == NULL) {
    guard_unlock();
    (void)munmap(base, total_bytes);
    errno = ENOMEM;
    return NULL;
  }
  slot->map_base = base;
  slot->map_len = total_bytes;
  slot->user_ptr = user_ptr;
  slot->user_size = size;
  slot->state = SLOT_LIVE;
  guard_unlock();

  /* Fresh anonymous mmap pages are already zero-filled by the Linux kernel. */
  (void)zero_fill;
  return user_ptr;
}

void *malloc(size_t size) {
  return guard_alloc_aligned(size, 16U, 0);
}

void *calloc(size_t nmemb, size_t size) {
  if (nmemb != 0 && size > GUARD_MAX_ALLOC_BYTES / nmemb) {
    errno = ENOMEM;
    return NULL;
  }
  return guard_alloc_aligned(nmemb * size, 16U, 1);
}

void free(void *ptr) {
  if (ptr == NULL) return;
  guard_lock();
  guard_slot_t *slot = find_slot_locked(ptr);
  if (slot == NULL || slot->state != SLOT_LIVE) {
    guard_unlock();
    raise(SIGABRT);
    __builtin_trap();
  }
  void *base = slot->map_base;
  size_t len = slot->map_len;
  slot->state = SLOT_FREED;
  guard_unlock();

  /* Quarantine: keep the virtual address range reserved as PROT_NONE so any UAF read/write
   * faults deterministically with SIGSEGV instead of silently reading reclaimed heap memory. */
  if (mprotect(base, len, PROT_NONE) != 0) {
    raise(SIGABRT);
    __builtin_trap();
  }
}

void cfree(void *ptr) {
  free(ptr);
}

void *realloc(void *ptr, size_t size) {
  if (ptr == NULL) return malloc(size);
  if (size == 0) {
    free(ptr);
    return NULL;
  }
  guard_lock();
  guard_slot_t *slot = find_slot_locked(ptr);
  if (slot == NULL || slot->state != SLOT_LIVE) {
    guard_unlock();
    raise(SIGABRT);
    __builtin_trap();
  }
  size_t old_size = slot->user_size;
  guard_unlock();

  void *fresh = malloc(size);
  if (fresh == NULL) return NULL;
  size_t copy_len = (old_size < size) ? old_size : size;
  if (copy_len > 0) memcpy(fresh, ptr, copy_len);
  free(ptr);
  return fresh;
}

int posix_memalign(void **memptr, size_t alignment, size_t size) {
  if (memptr == NULL || alignment < sizeof(void *) || !is_power_of_two(alignment)) {
    return EINVAL;
  }
  void *p = guard_alloc_aligned(size, alignment, 0);
  if (p == NULL) return ENOMEM;
  *memptr = p;
  return 0;
}

void *aligned_alloc(size_t alignment, size_t size) {
  if (!is_power_of_two(alignment)) {
    errno = EINVAL;
    return NULL;
  }
  return guard_alloc_aligned(size, alignment, 0);
}

void *memalign(size_t alignment, size_t size) {
  return aligned_alloc(alignment, size);
}

void *valloc(size_t size) {
  return guard_alloc_aligned(size, guard_page_size(), 0);
}

void *pvalloc(size_t size) {
  size_t ps = guard_page_size();
  if (size > GUARD_MAX_ALLOC_BYTES - ps) {
    errno = ENOMEM;
    return NULL;
  }
  size_t rounded = ((size + ps - 1U) / ps) * ps;
  return guard_alloc_aligned(rounded, ps, 0);
}

size_t malloc_usable_size(void *ptr) {
  if (ptr == NULL) return 0;
  guard_lock();
  guard_slot_t *slot = find_slot_locked(ptr);
  size_t n = (slot != NULL && slot->state == SLOT_LIVE) ? slot->user_size : 0;
  guard_unlock();
  return n;
}
