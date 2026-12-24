#!/bin/bash
set -e

echo "=== Checking versions ==="

echo "1. Checking package.json..."
PKG_VERSION=$(node -p "require('./package.json').version")
echo "   package.json version: $PKG_VERSION"
if [ "$PKG_VERSION" != "0.18.0" ]; then
    echo "   ❌ FAIL: package.json version incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "2. Checking docs/package.json..."
DOCS_VERSION=$(node -p "require('./docs/package.json').version")
echo "   docs/package.json version: $DOCS_VERSION"
if [ "$DOCS_VERSION" != "0.18.0" ]; then
    echo "   ❌ FAIL: docs/package.json version incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "3. Checking src/cli/commands.ts VERSION..."
CLI_VERSION=$(grep 'export const VERSION =' src/cli/commands.ts | cut -d'"' -f2)
echo "   src/cli/commands.ts VERSION: $CLI_VERSION"
if [ "$CLI_VERSION" != "0.18.0" ]; then
    echo "   ❌ FAIL: src/cli/commands.ts VERSION incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "4. Checking src/cli/commands.ts VERIFIER_VERSION..."
VERIFIER_VERSION=$(grep 'export const VERIFIER_VERSION =' src/cli/commands.ts | cut -d'"' -f2)
echo "   src/cli/commands.ts VERIFIER_VERSION: $VERIFIER_VERSION"
if [ "$VERIFIER_VERSION" != "0.18.0" ]; then
    echo "   ❌ FAIL: src/cli/commands.ts VERIFIER_VERSION incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "5. Checking src/evaluator.ts VERSION..."
EVAL_VERSION=$(grep 'const VERSION: string =' src/evaluator.ts | cut -d'"' -f2)
echo "   src/evaluator.ts VERSION: $EVAL_VERSION"
if [ "$EVAL_VERSION" != "0.18.0" ]; then
    echo "   ❌ FAIL: src/evaluator.ts VERSION incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "6. Checking test/project.test.ts assertion..."
TEST_ASSERTION=$(grep 'assert.equal(version.version' test/project.test.ts | cut -d'"' -f2)
echo "   test/project.test.ts assertion: $TEST_ASSERTION"
if [ "$TEST_ASSERTION" != "0.18.0" ]; then
    echo "   ❌ FAIL: test/project.test.ts assertion incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "7. Checking test/experimental/coverage-prove.test.ts..."
COV_VERSION=$(grep 'tool_version:' test/experimental/coverage-prove.test.ts | cut -d'"' -f2)
echo "   test/experimental/coverage-prove.test.ts tool_version: $COV_VERSION"
if [ "$COV_VERSION" != "0.18.0" ]; then
    echo "   ❌ FAIL: test/experimental/coverage-prove.test.ts tool_version incorrect"
    exit 1
fi
echo "   ✓ OK"

echo "=== All version checks passed ✓ ==="