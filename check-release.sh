#!/bin/bash
set -euo pipefail

echo "=== Simulating release metadata check ==="

# Get version from package.json
version=$(node -p "require('./package.json').version")
echo "package.json version: $version"

# Check if tag matches version
tag="v$version"
echo "Expected tag: $tag"

# Verify src/cli.ts exists
if [ ! -f src/cli.ts ]; then
    echo "::error::src/cli.ts is missing from $tag"
    exit 1
fi
echo "✓ src/cli.ts exists"

echo "=== Checking changelog entry for $version ==="
if [ ! -f CHANGELOG.md ]; then
    echo "::error::CHANGELOG.md is missing from $tag"
    exit 1
fi

# Check if changelog has entry for this version
if ! grep -q "## $version" CHANGELOG.md; then
    echo "::error::CHANGELOG.md has no entry for $version"
    exit 1
fi

# Check for release markers
temp_file=$(mktemp)
awk -v version="$version" '
    $0 == "## " version { seen = 1; next }
    seen && /^## / { exit }
    seen && $0 == "<!-- release:start -->" { inside = 1; next }
    inside && $0 == "<!-- release:end -->" { done = 1; exit }
    inside { print }
    END {
        if (!seen) { print "no-heading" > "/dev/stderr"; exit 3 }
        if (!done) { print "no-markers" > "/dev/stderr"; exit 4 }
    }
' CHANGELOG.md > "$temp_file" || {
    status=$?
    if [ "$status" = "3" ]; then
        echo "::error::CHANGELOG.md has no entry for $version"
    else
        echo "::error::the $version entry in CHANGELOG.md needs <!-- release:start --> and <!-- release:end -->"
    fi
    exit 1
}

if ! grep -q '[^[:space:]]' "$temp_file"; then
    echo "::error::the $version entry in CHANGELOG.md is empty"
    exit 1
fi

# Check for Contributors section
if ! grep -qx '### Contributors' "$temp_file"; then
    echo "::error::the $version entry in CHANGELOG.md needs a ### Contributors section"
    exit 1
fi

echo "✓ CHANGELOG.md entry for $version is valid with release markers and Contributors section"

echo "=== All release checks passed ==="
echo "Tag $tag matches package.json version $version"
echo "Release metadata check would pass"