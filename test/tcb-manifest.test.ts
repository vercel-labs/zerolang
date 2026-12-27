import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { buildTcbManifest } from "../scripts/tcb-manifest.ts";

const ROOT = resolve(import.meta.dirname, "..");

test("tcb-manifest produces deterministic runtime closure and trusted-blob census on repo", () => {
  const m1 = buildTcbManifest(ROOT);
  const m2 = buildTcbManifest(ROOT);

  assert.equal(m1.ok, true, `unresolved edges: ${JSON.stringify(m1.edges.unresolved)}`);
  assert.equal(m1.manifestSha256, m2.manifestSha256, "manifestSha256 must be deterministic");
  assert.match(m1.manifestSha256, /^sha256:[0-9a-f]{64}$/);
  assert.ok(m1.runtimeTcb.fileCount > 50, "runtime TCB must cover verifier/prover closure");
  assert.ok(
    m1.runtimeTcb.fileCount <= m1.allReachable.fileCount,
    "runtime TCB must be a subset of allReachable",
  );
  assert.ok(
    m1.edges.workerUrls.some((e) => e.to === "src/verify/verify-worker.ts"),
    "worker URL edge to src/verify/verify-worker.ts must be captured",
  );
  assert.ok(
    m1.runtimeTcb.files.some((f) => f.path === "src/wasm/wasi.ts"),
    "runtime WASI import from src/wasm/verify-leaf.ts must be in runtimeTcb",
  );
  assert.ok(m1.nativeHelpers.fileCount >= 8, "native C/header helpers must be enumerated");
  assert.ok(m1.trustedBlobs.startupEnvelopes.length >= 12, "startup envelopes must be censused");
  assert.equal(
    m1.trustedBlobs.startupEnvelopes.filter((e) => e.sha256 === "unresolved").length,
    0,
    "every startup envelope digest must resolve",
  );
  assert.equal(m1.trustedBlobs.portableShims.length, 4, "all 4 portable OS shims must be censused");
  assert.ok(
    m1.trustedBlobs.auditedSyscallPrimitives.length >= 30,
    "audited_syscall_primitive catalog bundles must be censused",
  );

  const cli = spawnSync(process.execPath, [join(ROOT, "scripts", "tcb-manifest.ts"), "--root", ROOT], {
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /tcb-manifest:/);
});

test("tcb-manifest distinguishes type-only vs runtime/dynamic/worker edges and fails closed on unresolved imports", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-tcb-manifest-"));
  try {
    const srcDir = join(work, "src");
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(
      join(srcDir, "entry.ts"),
      [
        'import type { TypeOnlyA } from "./type-only-a.ts";',
        'import { type InlineTypeB } from "./inline-type-b.ts";',
        'import {} from "./empty-braces.ts";',
        "export type PrecedingAlias = { a: number };",
        'import { runtimeFn } from "./runtime-dep.ts";',
        "export type { TypeOnlyA, InlineTypeB };",
        "export async function load() {",
        '  const m = await import("./dynamic-dep.ts");',
        '  const w = new URL("./worker-dep.ts", import.meta.url);',
        "  return [runtimeFn(), m, w];",
        "}",
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(join(srcDir, "type-only-a.ts"), "export type TypeOnlyA = { a: number };\n", "utf8");
    writeFileSync(join(srcDir, "inline-type-b.ts"), "export type InlineTypeB = { b: string };\n", "utf8");
    writeFileSync(join(srcDir, "empty-braces.ts"), "export const sideEffect = 1;\n", "utf8");
    writeFileSync(join(srcDir, "runtime-dep.ts"), "export function runtimeFn(): number { return 1; }\n", "utf8");
    writeFileSync(join(srcDir, "dynamic-dep.ts"), "export const dyn = 2;\n", "utf8");
    writeFileSync(join(srcDir, "worker-dep.ts"), "export const worker = 3;\n", "utf8");

    const m = buildTcbManifest(work, ["src/entry.ts"]);
    assert.equal(m.ok, true);
    const runtimePaths = new Set(m.runtimeTcb.files.map((f) => f.path));
    assert.equal(runtimePaths.has("src/entry.ts"), true);
    assert.equal(runtimePaths.has("src/runtime-dep.ts"), true, "import after export type must remain runtime_static");
    assert.equal(runtimePaths.has("src/inline-type-b.ts"), true, "inline `import { type X }` evaluates module in Node and stays in runtime TCB");
    assert.equal(runtimePaths.has("src/empty-braces.ts"), true, "empty-brace `import {}` evaluates module in Node and stays in runtime TCB");
    assert.equal(runtimePaths.has("src/dynamic-dep.ts"), true, "dynamic import must enter runtime TCB");
    assert.equal(runtimePaths.has("src/worker-dep.ts"), true, "worker URL must enter runtime TCB");
    assert.equal(runtimePaths.has("src/type-only-a.ts"), false, "top-level import type must stay out of runtime TCB");
    assert.deepEqual(m.allReachable.typeOnlyExtraFiles, ["src/type-only-a.ts"]);
    assert.equal(m.edges.dynamic.length, 1);
    assert.equal(m.edges.workerUrls.length, 1);

    // Negative control: unresolved relative import MUST fail closed (`ok: false`).
    writeFileSync(
      join(srcDir, "broken.ts"),
      'import { missing } from "./does-not-exist.ts";\nexport const x = missing;\n',
      "utf8",
    );
    const mBad = buildTcbManifest(work, ["src/broken.ts"]);
    assert.equal(mBad.ok, false, "unresolved import must set ok: false");
    assert.equal(mBad.edges.unresolved.length, 1);
    assert.equal(mBad.edges.unresolved[0]!.to, "src/does-not-exist.ts");

    // Negative control 2: unresolved import inside a file reached only via a type-only edge MUST also fail closed.
    writeFileSync(
      join(srcDir, "type-holder.ts"),
      'import type { Missing } from "./missing-type-dep.ts";\nexport type Holder = Missing;\n',
      "utf8",
    );
    writeFileSync(
      join(srcDir, "entry-type-broken.ts"),
      'import type { Holder } from "./type-holder.ts";\nexport type Out = Holder;\n',
      "utf8",
    );
    const mTypeBad = buildTcbManifest(work, ["src/entry-type-broken.ts"]);
    assert.equal(mTypeBad.ok, false, "unresolved import inside type-only reachable file must set ok: false");
    assert.equal(mTypeBad.edges.unresolved.length, 1);
    assert.equal(mTypeBad.edges.unresolved[0]!.from, "src/type-holder.ts");
    assert.equal(mTypeBad.edges.unresolved[0]!.to, "src/missing-type-dep.ts");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
