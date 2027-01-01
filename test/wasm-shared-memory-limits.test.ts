/**
 * Test for shared memory limits validation with threads feature
 */
import { test } from "scriptc:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { decodeWasmModule } from "../src/wasm/decode.ts";
import { validateWasmModuleBytes } from "../src/wasm/validate.ts";

test("shared memory module validates with threads feature", () => {
  const wasmPath = join(process.cwd(), "test/fixtures/wasm/threads-shared-memory.wasm");
  const bytes = Array.from(readFileSync(wasmPath));
  
  // Should decode with threads enabled
  const decoded = decodeWasmModule(bytes, { threads: true });
  if (!decoded.ok) {
    throw new Error(`Failed to decode with threads: ${decoded.code} - ${decoded.message}`);
  }
  
  // Should validate with threads enabled
  const validated = validateWasmModuleBytes(bytes, { threads: true });
  if (!validated.ok) {
    throw new Error(`Failed to validate with threads: ${validated.code} - ${validated.message}`);
  }
  
  console.log("✓ Threads module validates with threads feature");
});

test("shared memory module fails validation without threads feature", () => {
  const wasmPath = join(process.cwd(), "test/fixtures/wasm/threads-shared-memory.wasm");
  const bytes = Array.from(readFileSync(wasmPath));
  
  // Should fail to decode without threads
  const decoded = decodeWasmModule(bytes, { threads: false });
  if (decoded.ok) {
    throw new Error(`Should have failed to decode without threads`);
  }
  if (decoded.code !== "wasm-invalid-limits") {
    throw new Error(`Expected wasm-invalid-limits, got: ${decoded.code}`);
  }
  
  // Should fail to validate without threads  
  const validated = validateWasmModuleBytes(bytes, { threads: false });
  if (validated.ok) {
    throw new Error(`Should have failed to validate without threads`);
  }
  if (validated.code !== "wasm-invalid-limits") {
    throw new Error(`Expected wasm-invalid-limits, got: ${validated.code}`);
  }
  
  console.log("✓ Threads module correctly fails without threads feature");
});

test("simple wasm still validates without threads", () => {
  const wasmPath = join(process.cwd(), "test/fixtures/wasm/sum-loop.hex");
  const bytes = Array.from(readFileSync(wasmPath));
  
  const validated = validateWasmModuleBytes(bytes, { threads: false });
  if (!validated.ok) {
    throw new Error(`Simple wasm should validate: ${validated.code} - ${validated.message}`);
  }
  
  console.log("✓ Simple wasm validates without threads");
});