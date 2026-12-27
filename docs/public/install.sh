#!/bin/sh
# Install the zerolang command line from a GitHub release, into a directory of its own,
# without root.
#
#   curl -fsSL https://zerolang.ai/install.sh | sh
#
# ZEROLANG_VERSION  release to install, such as 0.18.2 (default: the latest release)
# ZEROLANG_REF      build from source at this git ref instead of downloading a release
# ZEROLANG_PREFIX   install directory (default: $HOME/.zerolang)
#
# The command lands in $ZEROLANG_PREFIX/bin as `zero`, and the verified routine catalog
# lands in $ZEROLANG_PREFIX/catalog. On Linux the static `guest-exec` helper from the same
# release is installed next to `zero`, because the commands that run a leaf need it. A
# release install needs curl, tar, plus sha256sum or shasum. Building from source needs
# git, Node.js 24 or newer, pnpm, clang, and (except on macOS) ld.lld.
set -eu

repo="${ZEROLANG_REPO:-vercel-labs/zerolang}"
releases="${ZEROLANG_RELEASES:-https://github.com/$repo/releases}"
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

# Resolve a relative prefix now: a source build runs inside a checkout, so a relative
# path would install into that checkout and the printed PATH would not resolve.
case "$prefix" in
  /*) ;;
  *) prefix="$(pwd)/$prefix" ;;
esac

bin="$prefix/bin"

finish() {
  printf 'Installed %s into %s\n' "$1" "$bin"
  printf 'Add the command to your PATH:\n'
  # shellcheck disable=SC2016  # $PATH is text printed for the reader, not expanded here
  printf '  export PATH="%s:$PATH"\n' "$bin"
  "$bin/zero" --version || fail 'the installed command did not run'
}

# ---- build from source, only when a ref is asked for ---------------------

build_from_source() {
  ref="$1"
  need_cmd git
  need_cmd node
  need_cmd pnpm
  need_cmd clang
  need_cmd uname
  if [ "$(uname -s)" != Darwin ]; then
    need_cmd ld.lld
  fi

  node_major="$(node -p 'process.versions.node.split(".")[0]')"
  case "$node_major" in
    '' | *[!0-9]*) fail 'could not read the Node.js version from: node --version' ;;
  esac
  if [ "$node_major" -lt 24 ]; then
    fail "Node.js 24 or newer is required; found $(node --version)"
  fi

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
    fail 'pnpm run build failed'
  fi

  # The command line is dist/zero once the project tool is in the tree; before that the
  # same entry point is what src/index.ts builds.
  built=dist/zero
  if [ ! -f "$built" ]; then
    built=dist/zerolang-eval
  fi
  if [ ! -f "$built" ]; then
    fail 'the build wrote neither dist/zero nor dist/zerolang-eval'
  fi

  mkdir -p "$bin"
  install -m 755 "$built" "$bin/zero" || fail "could not write $bin/zero"
  if [ "$(uname -s)" = "Linux" ] && [ -f native/guest-exec.c ]; then
    mkdir -p dist
    if clang -std=c11 -O2 -Wall -Wextra -Werror -o dist/guest-exec native/guest-exec.c >/dev/null 2>&1; then
      install -m 755 dist/guest-exec "$bin/guest-exec" || fail "could not write $bin/guest-exec"
    fi
  fi
  if [ -d catalog ]; then
    rm -rf "$prefix/catalog.new"
    cp -R catalog "$prefix/catalog.new" || fail "could not copy catalog into $prefix"
    rm -rf "$prefix/catalog"
    mv "$prefix/catalog.new" "$prefix/catalog" || fail "could not install $prefix/catalog"
  fi
  finish zero
}

# ---- install a release ----------------------------------------------------

# The asset names are the ones .github/workflows/release.yml publishes.
asset_and_helper() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64 | amd64) arch_name=x64; helper=guest-exec-linux-x64 ;;
        aarch64 | arm64) arch_name=arm64; helper=guest-exec-linux-arm64 ;;
        *) fail "no Linux release asset for $arch; see $releases" ;;
      esac
      # A musl host cannot run the glibc build. The helper is static and serves both.
      musl=0
      for candidate in /lib/ld-musl-*.so.1; do
        if [ -e "$candidate" ]; then musl=1; fi
      done
      if [ "$musl" -eq 1 ]; then
        asset="zero-linux-musl-$arch_name"
      else
        asset="zero-linux-$arch_name"
      fi
      ;;
    Darwin)
      helper=''
      case "$arch" in
        arm64) asset=zero-darwin-arm64 ;;
        x86_64) asset=zero-darwin-x64 ;;
        *) fail "no macOS release asset for $arch; see $releases" ;;
      esac
      ;;
    *)
      fail "no release asset for $os; on Windows download zero-win32-x64.exe from $releases/latest"
      ;;
  esac
}

checksum_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail 'neither sha256sum nor shasum is available'
  fi
}

fetch() {
  if ! curl -fsSL "$1" -o "$2"; then
    fail "could not download $1"
  fi
}

verify() { # directory, name, checksums
  expected="$(awk -v name="$2" '$2 == name { print $1; exit }' "$3")"
  if [ -z "$expected" ]; then
    fail "CHECKSUMS.txt has no entry for $2"
  fi
  actual="$(checksum_of "$1/$2")"
  if [ "$expected" != "$actual" ]; then
    fail "checksum mismatch for $2"
  fi
}

install_release() {
  need_cmd curl
  need_cmd awk
  need_cmd install
  need_cmd uname

  if [ -n "${ZEROLANG_VERSION:-}" ]; then
    baseurl="$releases/download/v${ZEROLANG_VERSION}"
  else
    baseurl="$releases/latest/download"
  fi

  asset_and_helper
  tmp="$(mktemp -d)" || fail 'could not create a temporary directory'
  trap 'rm -rf "$tmp"' EXIT INT TERM

  printf 'Downloading %s from %s\n' "$asset" "$baseurl"
  fetch "$baseurl/$asset" "$tmp/$asset"
  fetch "$baseurl/CHECKSUMS.txt" "$tmp/CHECKSUMS.txt"
  verify "$tmp" "$asset" "$tmp/CHECKSUMS.txt"

  mkdir -p "$bin"
  install -m 755 "$tmp/$asset" "$bin/zero" || fail "could not write $bin/zero"

  # Older releases predate the helper, so a release that does not list one installs without it.
  # A release that does list one needs it on this host: the leaf commands fail without it, so a
  # failed download or a bad digest is an install failure, not a warning.
  if [ -n "${helper:-}" ]; then
    if awk -v name="$helper" '$2 == name { found = 1 } END { exit !found }' "$tmp/CHECKSUMS.txt"; then
      fetch "$baseurl/$helper" "$tmp/$helper"
      verify "$tmp" "$helper" "$tmp/CHECKSUMS.txt"
      install -m 755 "$tmp/$helper" "$bin/guest-exec" || fail "could not write $bin/guest-exec"
    fi
  fi

  # Install the verified routine catalog into $prefix/catalog when the release ships
  # catalog.tar.gz. Reject path traversal or symlinks before moving it into place.
  if awk '$2 == "catalog.tar.gz" { found = 1 } END { exit !found }' "$tmp/CHECKSUMS.txt"; then
    need_cmd tar
    fetch "$baseurl/catalog.tar.gz" "$tmp/catalog.tar.gz"
    verify "$tmp" "catalog.tar.gz" "$tmp/CHECKSUMS.txt"
    if tar -tzf "$tmp/catalog.tar.gz" | grep -Eq '(^/|^\.\./|/\.\./|/\.\.$)'; then
      fail 'catalog.tar.gz contains an unsafe path'
    fi
    mkdir -p "$tmp/catalog-stage"
    if ! tar -xzf "$tmp/catalog.tar.gz" -C "$tmp/catalog-stage"; then
      fail 'could not extract catalog.tar.gz'
    fi
    if [ ! -d "$tmp/catalog-stage/catalog" ]; then
      fail 'catalog.tar.gz did not contain a top-level catalog/ directory'
    fi
    if [ -n "$(find "$tmp/catalog-stage/catalog" -type l 2>/dev/null)" ]; then
      fail 'catalog.tar.gz must not contain symlinks'
    fi
    rm -rf "$prefix/catalog.new"
    mv "$tmp/catalog-stage/catalog" "$prefix/catalog.new" || fail "could not stage $prefix/catalog"
    rm -rf "$prefix/catalog"
    mv "$prefix/catalog.new" "$prefix/catalog" || fail "could not install $prefix/catalog"
  fi

  finish zero
}

if [ -n "${ZEROLANG_REF:-}" ]; then
  build_from_source "$ZEROLANG_REF"
else
  install_release
fi
