import { readFileSync } from "node:fs";
import { join } from "node:path";

// Prerender the original example asset without a second checked-in copy.
export function GET() {
  const bytes = readFileSync(
    join(process.cwd(), "../examples/ocean-wasm/ocean.wgsl"),
  );
  return new Response(bytes, {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}
