import { Footer } from "@vercel/geistdocs/footer";
import { Navbar } from "@vercel/geistdocs/navbar";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";

export function DocsFrame({ children }: { children: ReactNode }) {
  return (
    <>
      <Navbar config={config} />
      {children}
      <Footer />
    </>
  );
}
