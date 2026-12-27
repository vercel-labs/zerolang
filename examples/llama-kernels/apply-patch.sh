#!/usr/bin/env bash
set -euo pipefail

# Applies the verified Q4_0 and Q8_0 zerolang AVX-512 VNNI kernels to a pinned llama.cpp checkout.
LLAMA_COMMIT="0376b39f91ade6d482b3a863771cb18114c6fa9e"
LLAMA_REPO="https://github.com/ggml-org/llama.cpp.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="${SCRIPT_DIR}/kernels"
HOOK_DIR="${SCRIPT_DIR}/hook"
LLAMA_DIR=""
ALLOW_UNPINNED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --llama-dir) LLAMA_DIR="$2"; shift 2 ;;
    --allow-unpinned) ALLOW_UNPINNED=1; shift ;;
    -h|--help)
      echo "Usage: bash examples/llama-kernels/apply-patch.sh --llama-dir <path> [--allow-unpinned]"
      echo "Clones ggml-org/llama.cpp at pinned commit ${LLAMA_COMMIT} if <path> does not exist, then applies the kernel hook."
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$LLAMA_DIR" ]]; then
  echo "Error: --llama-dir <path> is required." >&2
  exit 2
fi

if [[ ! -d "$LLAMA_DIR/.git" ]]; then
  mkdir -p "$(dirname "$LLAMA_DIR")"
  git clone --no-checkout "$LLAMA_REPO" "$LLAMA_DIR"
  git -C "$LLAMA_DIR" fetch --depth 1 origin "$LLAMA_COMMIT"
  git -C "$LLAMA_DIR" checkout --detach "$LLAMA_COMMIT"
else
  CUR_SHA="$(git -C "$LLAMA_DIR" rev-parse HEAD)"
  if [[ "$CUR_SHA" != "$LLAMA_COMMIT" && "$ALLOW_UNPINNED" -ne 1 ]]; then
    echo "Error: $LLAMA_DIR is at $CUR_SHA, expected pinned commit $LLAMA_COMMIT (pass --allow-unpinned to override)." >&2
    exit 1
  fi
fi

CPU_DIR="${LLAMA_DIR}/ggml/src/ggml-cpu"
cp "${HOOK_DIR}/zl_llama_kernels.h" "${CPU_DIR}/zl_llama_kernels.h"
cp "${HOOK_DIR}/zl_llama_hook.cpp" "${CPU_DIR}/zl_llama_hook.cpp"

python3 - "${CPU_DIR}" "${KERNEL_DIR}" << 'PY'
import json, pathlib, sys

cpu_dir = pathlib.Path(sys.argv[1])
kernel_dir = sys.argv[2]

# 1. Patch ggml/src/ggml-cpu/CMakeLists.txt
cm_path = cpu_dir / "CMakeLists.txt"
cm = cm_path.read_text()
if "zl_llama_hook.cpp" not in cm:
    marker = "ggml-cpu/repack.cpp"
    if marker not in cm:
        raise SystemExit(f"FATAL: expected '{marker}' in {cm_path}")
    cm = cm.replace(marker, marker + "\n        ggml-cpu/zl_llama_hook.cpp", 1)
    cm_path.write_text(cm)

# Write generated default kernel directory header so the patched binary finds the .hex files from any cwd
(cpu_dir / "zl_llama_kernel_dir.h").write_text(
    f"#pragma once\n#define ZL_DEFAULT_KERNEL_DIR {json.dumps(kernel_dir)}\n"
)

# 2. Patch ggml/src/ggml-cpu/ggml-cpu.cpp to register CPU_ZL_REPACK16 extra buffer type
cpp_path = cpu_dir / "ggml-cpu.cpp"
cpp = cpp_path.read_text()
if "ggml_backend_cpu_zl_repack16_buffer_type" not in cpp:
    fn_anchor = "ggml_backend_cpu_get_extra_buffer_types"
    repack_anchor = "#ifdef GGML_USE_CPU_REPACK"
    if fn_anchor not in cpp or repack_anchor not in cpp:
        raise SystemExit(f"FATAL: expected '{fn_anchor}' and '{repack_anchor}' in {cpp_path}")
    idx = cpp.index(fn_anchor)
    line_start = cpp.rfind("\n", 0, idx) + 1
    decl = 'extern "C" ggml_backend_buffer_type_t ggml_backend_cpu_zl_repack16_buffer_type(void);\n\n'
    cpp = cpp[:line_start] + decl + cpp[line_start:]
    reg = (
        "        if (ggml_backend_cpu_zl_repack16_buffer_type()) {\n"
        "            bufts.push_back(ggml_backend_cpu_zl_repack16_buffer_type());\n"
        "        }\n\n"
    )
    cpp = cpp.replace(repack_anchor, reg + repack_anchor, 1)
    cpp_path.write_text(cpp)
PY

echo "Patched ${LLAMA_DIR} cleanly (kernels loaded from ${KERNEL_DIR})."
