import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

const nav = [
  { href: "/install", label: "Install" },
  { href: "/getting-started", label: "Getting started" },
  { href: "/cli", label: "CLI" },
  { href: "/program-format", label: "Program format" },
  { href: "/catalog", label: "Catalog" },
  { href: "/examples", label: "Examples" },
];

export const metadata: Metadata = {
  metadataBase: new URL("https://zerolang.ai"),
  title: {
    default: "zerolang",
    template: "%s | zerolang",
  },
  description:
    "zerolang is a development system for programs written directly as hex machine code and checked by a verifier, with no compiler or assembler.",
  openGraph: {
    title: "zerolang",
    description:
      "Programs written directly as hex machine code and checked by a verifier, with no compiler or assembler.",
    url: "https://zerolang.ai",
    siteName: "zerolang",
    type: "website",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a className="skip" href="#content">
          Skip to content
        </a>
        <header className="site-header">
          <Link className="wordmark" href="/">
            zerolang
          </Link>
          <nav aria-label="Documentation">
            {nav.map((item) => (
              <Link key={item.href} href={item.href}>
                {item.label}
              </Link>
            ))}
          </nav>
        </header>
        <main id="content">{children}</main>
        <footer className="site-footer">
          <p>
            Release 0.10.0. Apache-2.0.{" "}
            <a href="https://github.com/vercel-labs/zerolang">Source on GitHub</a>
          </p>
        </footer>
      </body>
    </html>
  );
}
