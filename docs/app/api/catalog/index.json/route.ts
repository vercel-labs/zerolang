import { getCatalogIndexJson } from "@/lib/catalog";

// Prerender the build-time catalog index without checking in a generated copy.
export function GET() {
  return new Response(getCatalogIndexJson(), {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=3600, stale-while-revalidate=86400",
    },
  });
}
