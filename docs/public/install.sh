#!/bin/sh
# Build the zerolang evaluator from source and install it into a directory of its
# own, without root.
#
#   curl -fsSL https://zerolang.ai/install.sh | sh
#
# ZEROLANG_REF      git ref to build (default: next)
# ZEROLANG_VERSION  tagged version to build instead, such as 0.10.0 (uses tag v0.10.0)
# ZEROLANG_PREFIX   install directory (default: $HOME/.zerolang)
#
# The command lands in $ZEROLANG_PREFIX/bin. Building needs git, Node.js 24 or
# newer, pnpm, clang, and lld.
set -eu

repo="vercel-labs/zerolang"
ref="${ZEROLANG_REF:-next}"
prefix="${ZEROLANG_PREFIX:-${HOME:-}/.zerolang}"

if [ -n "${ZEROLANG_VERSION:-}" ]; then
  ref="v${ZEROLANG_VERSION}"
fi

fail() {
  printf 'zerolang install: %s\n' "$1" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

if [ -z "$prefix" ]; then
  fail 'HOME is not set; set ZEROLANG_PREFIX to choose an install directory'
fi

# Resolve a relative prefix now: the build runs inside a checkout, so a relative
# path would install into that checkout and the printed PATH would not resolve.
case "$prefix" in
  /*) ;;
  *) prefix="$(pwd)/$prefix" ;;
esac

need_cmd git
need_cmd node
need_cmd pnpm
need_cmd clang
need_cmd ld.lld

node_major="$(node -p 'process.versions.node.split(".")[0]')"
case "$node_major" in
  ''|*[!0-9]*) fail "could not read the Node.js version from: node --version" ;;
esac
if [ "$node_major" -lt 24 ]; then
  fail "Node.js 24 or newer is required; found $(node --version)"
fi

mkdir -p "$prefix"
work="$prefix/.build"
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT INT TERM

printf 'Building zerolang from %s at %s\n' "$repo" "$ref"
if ! git clone --quiet --depth 1 --branch "$ref" "https://github.com/$repo.git" "$work/src"; then
  fail "could not clone $repo at $ref"
fi

cd "$work/src"
if ! pnpm install --frozen-lockfile --silent; then
  fail 'pnpm could not install the build dependencies'
fi
if ! pnpm run build >/dev/null; then
  fail 'the build failed; clang and lld must be on PATH'
fi

mkdir -p "$prefix/bin"
if ! install -m 755 dist/zerolang-eval "$prefix/bin/zerolang-eval"; then
  fail "could not write $prefix/bin/zerolang-eval"
fi

printf 'Installed zerolang into %s\n' "$prefix/bin"
printf 'Add the command to your PATH:\n'
printf '  export PATH="%s:$PATH"\n' "$prefix/bin"
printf 'Then check the version:\n'
printf '  zerolang-eval --version --json\n'
