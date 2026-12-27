#!/usr/bin/env bash
set -euo pipefail

# One-command verification, build, greedy parity, and paired benchmark against stock llama.cpp.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
LLAMA_COMMIT="0376b39f91ade6d482b3a863771cb18114c6fa9e"
WORKDIR=""
QUANT="q4_0"
MODEL=""
THREADS=8
PAIRS=5
VALIDATE_ONLY=0
PROMPT="Explain why deterministic verification of machine code matters in systems engineering."

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workdir) WORKDIR="$2"; shift 2 ;;
    --quant) QUANT="$(echo "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --threads) THREADS="$2"; shift 2 ;;
    --pairs) PAIRS="$2"; shift 2 ;;
    --validate-only) VALIDATE_ONLY=1; shift ;;
    -h|--help)
      echo "Usage: bash examples/llama-kernels/bench.sh [--quant q4_0|q8_0] [--model <gguf>] [--threads N] [--pairs N] [--workdir <dir>] [--validate-only]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

umask 077

validate_private_dir() {
  python3 - "$1" << 'PY'
import os, stat, sys
p = sys.argv[1]
st = os.lstat(p)
if stat.S_ISLNK(st.st_mode):
    raise SystemExit(f"FATAL: refusing symlink directory: {p}")
if not stat.S_ISDIR(st.st_mode):
    raise SystemExit(f"FATAL: path is not a directory: {p}")
if st.st_uid != os.getuid():
    raise SystemExit(f"FATAL: refusing directory not owned by current user (uid={st.st_uid}): {p}")
if (st.st_mode & 0o022) != 0:
    raise SystemExit(f"FATAL: refusing group/world-writable directory (mode={oct(stat.S_IMODE(st.st_mode))}): {p}")
PY
}

verify_checkout() {
  local dir="$1"
  local kind="$2"
  validate_private_dir "$dir"
  if [[ ! -d "$dir/.git" || -L "$dir/.git" ]]; then
    echo "FATAL: $dir is not a real git checkout" >&2
    exit 1
  fi
  local got_sha
  got_sha="$(git -C "$dir" rev-parse --verify HEAD)"
  if [[ "$got_sha" != "$LLAMA_COMMIT" ]]; then
    echo "FATAL: $dir is at commit $got_sha, expected pinned commit $LLAMA_COMMIT" >&2
    exit 1
  fi
  python3 - "$dir" "$kind" << 'PY'
import subprocess, sys
d, kind = sys.argv[1], sys.argv[2]
out = subprocess.check_output(["git", "-C", d, "status", "--porcelain", "-uall"], text=True)
allowed = set() if kind == "stock" else {
    "ggml/src/ggml-cpu/CMakeLists.txt",
    "ggml/src/ggml-cpu/ggml-cpu.cpp",
    "ggml/src/ggml-cpu/zl_llama_hook.cpp",
    "ggml/src/ggml-cpu/zl_llama_kernels.h",
    "ggml/src/ggml-cpu/zl_llama_kernel_dir.h",
}
for line in out.splitlines():
    if not line.strip():
        continue
    rel = line[3:].strip()
    if rel not in allowed:
        raise SystemExit(f"FATAL: unexpected modified/untracked file in {kind} checkout ({d}): {rel}")
PY
}

if [[ -z "$WORKDIR" ]]; then
  if [[ -n "${XDG_CACHE_HOME:-}" ]]; then
    WORKDIR="${XDG_CACHE_HOME}/zl-llama-kernels"
  elif [[ -n "${HOME:-}" ]]; then
    WORKDIR="${HOME}/.cache/zl-llama-kernels"
  else
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/zl-llama-kernels.XXXXXX")"
  fi
fi

if [[ ! -e "$WORKDIR" && ! -L "$WORKDIR" ]]; then
  mkdir -p -m 0700 "$WORKDIR"
fi
validate_private_dir "$WORKDIR"

STOCK_SRC="${WORKDIR}/llama-stock"
PATCH_SRC="${WORKDIR}/llama-patched"

if [[ "$VALIDATE_ONLY" -eq 1 ]]; then
  [[ -e "$STOCK_SRC" || -L "$STOCK_SRC" ]] && verify_checkout "$STOCK_SRC" stock
  [[ -e "$PATCH_SRC" || -L "$PATCH_SRC" ]] && verify_checkout "$PATCH_SRC" patched
  echo "PASS workdir validation: ${WORKDIR}"
  exit 0
fi

case "$QUANT" in
  q4_0)
    MODEL_FILE="Llama-3.2-1B-Instruct-Q4_0.gguf"
    MODEL_URL="https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q4_0.gguf"
    ;;
  q8_0)
    MODEL_FILE="Llama-3.2-1B-Instruct-Q8_0.gguf"
    MODEL_URL="https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q8_0.gguf"
    ;;
  *)
    echo "Error: --quant must be q4_0 or q8_0 (got $QUANT)." >&2
    exit 2
    ;;
esac

echo "=== 1. Verify .hex kernels ==="
(cd "$REPO_ROOT" && node examples/llama-kernels/verify.ts)

if [[ -z "$MODEL" ]]; then
  MODEL="${WORKDIR}/${MODEL_FILE}"
  if [[ ! -f "$MODEL" ]]; then
    echo "=== 2. Download ${MODEL_FILE} ==="
    curl -fL --retry 3 -o "${MODEL}.tmp" "$MODEL_URL"
    mv "${MODEL}.tmp" "$MODEL"
  fi
fi

STOCK_BLD="${WORKDIR}/build-stock"
PATCH_BLD="${WORKDIR}/build-patched"

echo "=== 3. Prepare pinned llama.cpp checkouts ==="
if [[ ! -e "$PATCH_SRC" && ! -L "$PATCH_SRC" ]]; then
  bash "${SCRIPT_DIR}/apply-patch.sh" --llama-dir "$PATCH_SRC"
fi
verify_checkout "$PATCH_SRC" patched

if [[ ! -e "$STOCK_SRC" && ! -L "$STOCK_SRC" ]]; then
  git clone --no-hardlinks "$PATCH_SRC" "$STOCK_SRC"
  git -C "$STOCK_SRC" checkout --force --detach "$LLAMA_COMMIT"
  git -C "$STOCK_SRC" clean -fd
fi
verify_checkout "$STOCK_SRC" stock

NPROC="$(nproc 2>/dev/null || echo 4)"
CMAKE_COMMON=(
  -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_C_COMPILER=gcc
  -DCMAKE_CXX_COMPILER=g++
  -DGGML_NATIVE=ON
  -DGGML_OPENMP=OFF
  -DBUILD_SHARED_LIBS=OFF
  -DLLAMA_BUILD_TESTS=OFF
  -DLLAMA_BUILD_EXAMPLES=ON
  -DLLAMA_CURL=OFF
)

echo "=== 4. Build stock and patched llama.cpp ==="
cmake -S "$STOCK_SRC" -B "$STOCK_BLD" "${CMAKE_COMMON[@]}" >/dev/null
cmake --build "$STOCK_BLD" --target llama-bench llama-completion -j "$NPROC" >/dev/null
cmake -S "$PATCH_SRC" -B "$PATCH_BLD" "${CMAKE_COMMON[@]}" >/dev/null
cmake --build "$PATCH_BLD" --target llama-bench llama-completion -j "$NPROC" >/dev/null

echo "=== 5. Greedy token parity & verified .hex call trace ==="
export ZL_Q4_0_HEX="${SCRIPT_DIR}/kernels/q4_0_repack16x2_avx512vnni.hex"
export ZL_Q8_0_HEX="${SCRIPT_DIR}/kernels/q8_0_repack16x2_avx512vnni.hex"
STOCK_OUT="$("${STOCK_BLD}/bin/llama-completion" -m "$MODEL" -p "$PROMPT" -n 32 --temp 0 --seed 42 -t "$THREADS" --no-display-prompt -no-cnv 2>/dev/null)"
PATCH_ERR="${WORKDIR}/trace.err"
PATCH_OUT="$(ZL_LLAMA_TRACE=1 "${PATCH_BLD}/bin/llama-completion" -m "$MODEL" -p "$PROMPT" -n 32 --temp 0 --seed 42 -t "$THREADS" --no-display-prompt -no-cnv 2>"$PATCH_ERR")"
if [[ "$STOCK_OUT" != "$PATCH_OUT" ]]; then
  echo "FAIL: greedy output mismatch between stock and patched!" >&2
  exit 1
fi
echo "PASS: 32-token greedy output matches stock byte-for-byte."
grep "ZL_LLAMA_TRACE" "$PATCH_ERR" || true

echo "=== 6. Interleaved fresh-process paired benchmark (pairs=${PAIRS}, threads=${THREADS}, quant=${QUANT}) ==="
python3 - "${STOCK_BLD}/bin/llama-bench" "${PATCH_BLD}/bin/llama-bench" "$MODEL" "$THREADS" "$PAIRS" << 'PY'
import csv, io, math, random, subprocess, sys

stock_bin, patch_bin, model, threads, pairs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])

def run_bench(binary, p_tok, n_tok):
    cmd = [binary, "-m", model, "-t", threads, "-p", str(p_tok), "-n", str(n_tok), "-r", "1", "-o", "csv"]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    rows = list(csv.DictReader(io.StringIO(out)))
    return float(rows[-1]["avg_ts"])

def fmt_speed(ratio):
    return f"{ratio:.4f}× faster" if ratio >= 1.0 else f"{1.0 / ratio:.4f}× slower"

def summarize(label, p_tok, n_tok):
    rng = random.Random(2026)
    s_vals, p_vals = [], []
    for _ in range(pairs):
        order = ["stock", "patch"] if rng.random() < 0.5 else ["patch", "stock"]
        res = {}
        for arm in order:
            res[arm] = run_bench(stock_bin if arm == "stock" else patch_bin, p_tok, n_tok)
        s_vals.append(res["stock"])
        p_vals.append(res["patch"])
    mean_s = sum(s_vals) / len(s_vals)
    mean_p = sum(p_vals) / len(p_vals)
    logs = [math.log(p / s) for s, p in zip(s_vals, p_vals)]
    ml = sum(logs) / len(logs)
    if len(logs) > 1:
        var = sum((x - ml) ** 2 for x in logs) / (len(logs) - 1)
        se = math.sqrt(var / len(logs))
        t_crit = 2.776 if len(logs) == 5 else (2.262 if len(logs) == 10 else 2.045)
        lo, hi = math.exp(ml - t_crit * se), math.exp(ml + t_crit * se)
        ci = f" (95% CI [{fmt_speed(lo)}, {fmt_speed(hi)}])"
    else:
        ci = ""
    print(f"{label:8s}: stock={mean_s:7.2f} tok/s  patched={mean_p:7.2f} tok/s  ->  {fmt_speed(math.exp(ml))}{ci}")

summarize("tg128", 0, 128)
summarize("pp512", 512, 0)
PY
