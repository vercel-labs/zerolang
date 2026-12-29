/*
 * Standalone reference DIMACS CNF + LRAT (RUP) proof checker (`lrat_c_ref`).
 *
 * Security & honesty invariants:
 * - Explicitly `checker_origin: "unproved_native"` (`kernel_checked` only;
 *   NEVER eligible for `mechanized_certified`, which requires a HOL4/CakeML
 *   compiled binary such as `cake_lpr` or `cake_lsr`).
 * - Full-consumption strict DIMACS CNF parser: rejects missing/duplicate
 *   headers, truncated clauses, clause count mismatches, out-of-range
 *   literals, `-0`, and non-integer tokens.
 * - Strict LRAT RUP checker: verifies every addition step exclusively over
 *   declared active hint clause IDs, enforces deletion steps, and succeeds
 *   ONLY when the empty clause (`[]`) is derived.
 * - Prints exact single line `VERIFIED\n` to stdout with empty stderr and
 *   exit code `0` on success; prints nothing to stdout and exits non-zero
 *   on any error.
 */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FILE_BYTES (32u * 1024u * 1024u)
#define MAX_VARS 2000000
#define MAX_CLAUSES 4000000

typedef struct {
  int32_t *lits;
  size_t len;
  int active;
} Clause;

typedef struct {
  Clause *items;
  size_t cap;
  int32_t max_id;
} ClauseDb;

static int read_entire_file(const char *path, char **out_buf, size_t *out_len) {
  FILE *fp = fopen(path, "rb");
  if (fp == NULL) return -1;
  size_t cap = 4096;
  size_t len = 0;
  char *buf = (char *)malloc(cap + 1);
  if (buf == NULL) {
    fclose(fp);
    return -1;
  }
  for (;;) {
    if (len == cap) {
      if (cap >= MAX_FILE_BYTES) {
        free(buf);
        fclose(fp);
        return -1;
      }
      size_t next_cap = cap * 2;
      if (next_cap > MAX_FILE_BYTES) next_cap = MAX_FILE_BYTES;
      char *nb = (char *)realloc(buf, next_cap + 1);
      if (nb == NULL) {
        free(buf);
        fclose(fp);
        return -1;
      }
      buf = nb;
      cap = next_cap;
    }
    size_t n = fread(buf + len, 1, cap - len, fp);
    len += n;
    if (n == 0) {
      if (ferror(fp)) {
        free(buf);
        fclose(fp);
        return -1;
      }
      break;
    }
    if (len == MAX_FILE_BYTES) {
      int extra = fgetc(fp);
      if (extra != EOF) {
        free(buf);
        fclose(fp);
        return -1;
      }
      break;
    }
  }
  fclose(fp);
  for (size_t i = 0; i < len; i++) {
    if (buf[i] == '\0') {
      free(buf);
      return -1;
    }
  }
  buf[len] = '\0';
  *out_buf = buf;
  *out_len = len;
  return 0;
}

static int parse_i32_strict(const char *tok, size_t len, int32_t *out) {
  if (len == 0) return -1;
  if (len == 2 && tok[0] == '-' && tok[1] == '0') return -1;
  size_t i = 0;
  int neg = 0;
  if (tok[0] == '-') {
    neg = 1;
    i = 1;
    if (len == 1) return -1;
  }
  int64_t acc = 0;
  for (; i < len; i++) {
    unsigned char ch = (unsigned char)tok[i];
    if (ch < '0' || ch > '9') return -1;
    acc = acc * 10 + (int64_t)(ch - '0');
    if (acc > (int64_t)INT32_MAX + 1) return -1;
  }
  int64_t val = neg ? -acc : acc;
  if (val <= INT32_MIN || val > INT32_MAX) return -1;
  *out = (int32_t)val;
  return 0;
}

static int db_ensure(ClauseDb *db, int32_t id) {
  if (id <= 0 || id > MAX_CLAUSES) return -1;
  size_t need = (size_t)id + 1;
  if (need <= db->cap) return 0;
  size_t next = db->cap == 0 ? 256 : db->cap;
  while (next < need) {
    if (next > MAX_CLAUSES) {
      next = (size_t)MAX_CLAUSES + 1;
      break;
    }
    next *= 2;
  }
  if (next < need) return -1;
  Clause *ni = (Clause *)realloc(db->items, next * sizeof(Clause));
  if (ni == NULL) return -1;
  memset(ni + db->cap, 0, (next - db->cap) * sizeof(Clause));
  db->items = ni;
  db->cap = next;
  return 0;
}

static void db_free(ClauseDb *db) {
  if (db->items != NULL) {
    for (size_t i = 0; i < db->cap; i++) {
      free(db->items[i].lits);
    }
    free(db->items);
  }
  db->items = NULL;
  db->cap = 0;
  db->max_id = 0;
}

static int db_put(ClauseDb *db, int32_t id, const int32_t *lits, size_t len) {
  if (db_ensure(db, id) != 0) return -1;
  if (db->items[id].active) return -1;
  int32_t *copy = NULL;
  if (len > 0) {
    copy = (int32_t *)malloc(len * sizeof(int32_t));
    if (copy == NULL) return -1;
    memcpy(copy, lits, len * sizeof(int32_t));
  }
  free(db->items[id].lits);
  db->items[id].lits = copy;
  db->items[id].len = len;
  db->items[id].active = 1;
  if (id > db->max_id) db->max_id = id;
  return 0;
}

static int parse_dimacs(const char *buf, size_t len, ClauseDb *db, int32_t *out_num_vars) {
  int32_t num_vars = -1;
  int32_t declared_clauses = -1;
  int32_t parsed_clauses = 0;

  int32_t *cur = NULL;
  size_t cur_len = 0;
  size_t cur_cap = 0;
  int in_clause = 0;

  size_t pos = 0;
  while (pos < len) {
    size_t line_start = pos;
    while (pos < len && buf[pos] != '\n') pos++;
    size_t line_end = pos;
    if (pos < len && buf[pos] == '\n') pos++;
    if (line_end > line_start && buf[line_end - 1] == '\r') line_end--;

    while (line_start < line_end && (buf[line_start] == ' ' || buf[line_start] == '\t')) line_start++;
    while (line_end > line_start && (buf[line_end - 1] == ' ' || buf[line_end - 1] == '\t')) line_end--;
    if (line_start == line_end) continue;

    if (buf[line_start] == 'c') {
      if (line_end - line_start == 1 || buf[line_start + 1] == ' ' || buf[line_start + 1] == '\t') {
        continue;
      }
      free(cur);
      return -1;
    }

    if (buf[line_start] == 'p') {
      if (num_vars >= 0) {
        free(cur);
        return -1;
      }
      size_t p = line_start + 1;
      if (p >= line_end || (buf[p] != ' ' && buf[p] != '\t')) {
        free(cur);
        return -1;
      }
      while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
      if (line_end - p < 3 || memcmp(buf + p, "cnf", 3) != 0) {
        free(cur);
        return -1;
      }
      p += 3;
      if (p >= line_end || (buf[p] != ' ' && buf[p] != '\t')) {
        free(cur);
        return -1;
      }
      while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
      size_t v_start = p;
      while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
      int32_t nv = 0;
      if (parse_i32_strict(buf + v_start, p - v_start, &nv) != 0 || nv < 0 || nv > MAX_VARS) {
        free(cur);
        return -1;
      }
      while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
      size_t c_start = p;
      while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
      int32_t nc = 0;
      if (parse_i32_strict(buf + c_start, p - c_start, &nc) != 0 || nc < 0 || nc > MAX_CLAUSES) {
        free(cur);
        return -1;
      }
      if (p != line_end) {
        free(cur);
        return -1;
      }
      num_vars = nv;
      declared_clauses = nc;
      continue;
    }

    if (num_vars < 0) {
      free(cur);
      return -1;
    }

    size_t p = line_start;
    while (p < line_end) {
      while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
      size_t t_start = p;
      while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
      int32_t lit = 0;
      if (parse_i32_strict(buf + t_start, p - t_start, &lit) != 0) {
        free(cur);
        return -1;
      }
      if (lit == 0) {
        parsed_clauses++;
        if (db_put(db, parsed_clauses, cur, cur_len) != 0) {
          free(cur);
          return -1;
        }
        cur_len = 0;
        in_clause = 0;
      } else {
        int32_t v = lit < 0 ? -lit : lit;
        if (v > num_vars) {
          free(cur);
          return -1;
        }
        if (cur_len == cur_cap) {
          size_t nc = cur_cap == 0 ? 16 : cur_cap * 2;
          int32_t *nb = (int32_t *)realloc(cur, nc * sizeof(int32_t));
          if (nb == NULL) {
            free(cur);
            return -1;
          }
          cur = nb;
          cur_cap = nc;
        }
        cur[cur_len++] = lit;
        in_clause = 1;
      }
    }
  }

  free(cur);
  if (num_vars < 0 || in_clause || parsed_clauses != declared_clauses) return -1;
  *out_num_vars = num_vars;
  return 0;
}

static int verify_lrat(const char *buf, size_t len, ClauseDb *db, int32_t num_vars) {
  int8_t *assign = (int8_t *)calloc((size_t)num_vars + 1, sizeof(int8_t));
  int32_t *trail = (int32_t *)malloc(((size_t)num_vars + 1) * sizeof(int32_t));
  if (assign == NULL || trail == NULL) {
    free(assign);
    free(trail);
    return -1;
  }

  int derived_empty = 0;
  size_t pos = 0;
  while (pos < len) {
    size_t line_start = pos;
    while (pos < len && buf[pos] != '\n') pos++;
    size_t line_end = pos;
    if (pos < len && buf[pos] == '\n') pos++;
    if (line_end > line_start && buf[line_end - 1] == '\r') line_end--;

    while (line_start < line_end && (buf[line_start] == ' ' || buf[line_start] == '\t')) line_start++;
    while (line_end > line_start && (buf[line_end - 1] == ' ' || buf[line_end - 1] == '\t')) line_end--;
    if (line_start == line_end) continue;
    if (buf[line_start] == 'c' &&
        (line_end - line_start == 1 || buf[line_start + 1] == ' ' || buf[line_start + 1] == '\t')) {
      continue;
    }

    size_t p = line_start;
    size_t t0_start = p;
    while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
    int32_t step_id = 0;
    if (parse_i32_strict(buf + t0_start, p - t0_start, &step_id) != 0 || step_id <= 0) {
      goto fail;
    }

    while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
    if (p >= line_end) goto fail;

    if (buf[p] == 'd' && (p + 1 == line_end || buf[p + 1] == ' ' || buf[p + 1] == '\t')) {
      p++;
      int saw_zero = 0;
      while (p < line_end) {
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        size_t ts = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        int32_t did = 0;
        if (parse_i32_strict(buf + ts, p - ts, &did) != 0) goto fail;
        if (did == 0) {
          saw_zero = 1;
          while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
          if (p != line_end) goto fail;
          break;
        }
        if (did < 0) goto fail;
        if ((size_t)did < db->cap && db->items[did].active) {
          db->items[did].active = 0;
          free(db->items[did].lits);
          db->items[did].lits = NULL;
          db->items[did].len = 0;
        }
      }
      if (!saw_zero) goto fail;
      continue;
    }

    if (step_id <= db->max_id) goto fail;

    int32_t *new_lits = NULL;
    size_t new_len = 0;
    size_t new_cap = 0;
    int saw_first_zero = 0;
    while (p < line_end) {
      while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
      size_t ts = p;
      while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
      int32_t lit = 0;
      if (parse_i32_strict(buf + ts, p - ts, &lit) != 0) {
        free(new_lits);
        goto fail;
      }
      if (lit == 0) {
        saw_first_zero = 1;
        break;
      }
      int32_t v = lit < 0 ? -lit : lit;
      if (v > num_vars) {
        free(new_lits);
        goto fail;
      }
      if (new_len == new_cap) {
        size_t nc = new_cap == 0 ? 16 : new_cap * 2;
        int32_t *nb = (int32_t *)realloc(new_lits, nc * sizeof(int32_t));
        if (nb == NULL) {
          free(new_lits);
          goto fail;
        }
        new_lits = nb;
        new_cap = nc;
      }
      new_lits[new_len++] = lit;
    }
    if (!saw_first_zero) {
      free(new_lits);
      goto fail;
    }

    size_t trail_len = 0;
    int tautology = 0;
    for (size_t i = 0; i < new_len; i++) {
      int32_t lit = new_lits[i];
      int32_t v = lit < 0 ? -lit : lit;
      int8_t neg_val = lit > 0 ? -1 : 1;
      if (assign[v] == -neg_val) {
        tautology = 1;
        break;
      }
      if (assign[v] == 0) {
        assign[v] = neg_val;
        trail[trail_len++] = v;
      }
    }

    int conflict = tautology;
    int saw_second_zero = 0;
    while (p < line_end) {
      while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
      if (p >= line_end) break;
      size_t ts = p;
      while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
      int32_t hid = 0;
      if (parse_i32_strict(buf + ts, p - ts, &hid) != 0) {
        free(new_lits);
        goto fail;
      }
      if (hid == 0) {
        saw_second_zero = 1;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        if (p != line_end) {
          free(new_lits);
          goto fail;
        }
        break;
      }
      if (hid < 0) {
        free(new_lits);
        goto fail;
      }
      if ((size_t)hid >= db->cap || !db->items[hid].active) {
        free(new_lits);
        goto fail;
      }
      if (conflict) continue;
      const Clause *hc = &db->items[hid];
      int already_true = 0;
      int unassigned = 0;
      int32_t unit_lit = 0;
      for (size_t j = 0; j < hc->len; j++) {
        int32_t l = hc->lits[j];
        int32_t v = l < 0 ? -l : l;
        int8_t want = l > 0 ? 1 : -1;
        if (assign[v] == want) {
          already_true = 1;
          break;
        }
        if (assign[v] == 0 && (unassigned == 0 || l != unit_lit)) {
          unassigned++;
          unit_lit = l;
        }
      }
      if (already_true) continue;
      if (unassigned == 0) {
        conflict = 1;
      } else if (unassigned == 1) {
        int32_t uv = unit_lit < 0 ? -unit_lit : unit_lit;
        assign[uv] = unit_lit > 0 ? 1 : -1;
        trail[trail_len++] = uv;
      } else {
        free(new_lits);
        goto fail;
      }
    }

    for (size_t i = 0; i < trail_len; i++) assign[trail[i]] = 0;

    if (!saw_second_zero || !conflict) {
      free(new_lits);
      goto fail;
    }
    if (db_put(db, step_id, new_lits, new_len) != 0) {
      free(new_lits);
      goto fail;
    }
    if (new_len == 0) derived_empty = 1;
    free(new_lits);
  }

  free(assign);
  free(trail);
  return derived_empty ? 0 : -1;

fail:
  free(assign);
  free(trail);
  return -1;
}

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  char *cnf_buf = NULL;
  size_t cnf_len = 0;
  char *lrat_buf = NULL;
  size_t lrat_len = 0;
  if (read_entire_file(argv[1], &cnf_buf, &cnf_len) != 0) return 3;
  if (read_entire_file(argv[2], &lrat_buf, &lrat_len) != 0) {
    free(cnf_buf);
    return 4;
  }

  ClauseDb db = {0};
  int32_t num_vars = 0;
  int ok = (parse_dimacs(cnf_buf, cnf_len, &db, &num_vars) == 0 &&
            verify_lrat(lrat_buf, lrat_len, &db, num_vars) == 0);

  db_free(&db);
  free(cnf_buf);
  free(lrat_buf);
  if (!ok) return 1;
  if (fputs("VERIFIED\n", stdout) == EOF || fflush(stdout) != 0) return 5;
  return 0;
}
