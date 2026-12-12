#!/bin/sh
# Install the zerolang evaluator from npm into a directory of its own.
#
#   curl -fsSL https://zerolang.ai/install.sh | sh
#
# ZEROLANG_VERSION  package version to install (default: 0.10.0)
# ZEROLANG_PREFIX   install directory (default: $HOME/.zerolang)
#
# The command lands in $ZEROLANG_PREFIX/bin. The script does not use root.
set -eu

version="${ZEROLANG_VERSION:-0.10.0}"
prefix="${ZEROLANG_PREFIX:-${HOME:-}/.zerolang}"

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

need_cmd node
need_cmd npm

node_major="$(node -p 'process.versions.node.split(".")[0]')"
case "$node_major" in
  ''|*[!0-9]*) fail "could not read the Node.js version from: node --version" ;;
esac
if [ "$node_major" -lt 24 ]; then
  fail "Node.js 24 or newer is required; found $(node --version)"
fi

mkdir -p "$prefix"

if ! npm install --global --prefix "$prefix" "zerolang@${version}"; then
  fail "npm could not install zerolang@${version}"
fi

bin_dir="$prefix/bin"
if [ ! -x "$bin_dir/zerolang-eval" ]; then
  fail "zerolang-eval was not installed into $bin_dir"
fi

printf 'Installed zerolang %s into %s\n' "$version" "$bin_dir"
printf 'Add the command to your PATH:\n'
printf '  export PATH="%s:$PATH"\n' "$bin_dir"
printf 'Then check the version:\n'
printf '  zerolang-eval --version --json\n'
