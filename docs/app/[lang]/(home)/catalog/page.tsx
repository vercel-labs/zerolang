import type { Metadata } from "next";
import { getCatalogStats, getInitialCatalogRoutines } from "@/lib/catalog";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { versionedOgImage } from "@/lib/og-version";
import { CatalogBrowser } from "./catalog-browser";

const title = "Routine catalog | zerolang";
const description =
  "Search and browse verified zerolang machine code routines by domain, target architecture, and ABI contract.";

interface CatalogPageProps {
  params: Promise<{ lang: string }>;
}

export const generateMetadata = async ({
  params,
}: CatalogPageProps): Promise<Metadata> => {
  const { lang } = await params;

  return {
    title,
    description,
    alternates: config.siteUrl
      ? { canonical: getLocalizedPath(lang, "/catalog") }
      : {},
    openGraph: {
      title,
      description,
      type: "website",
      ...(config.siteUrl ? { url: getLocalizedPath(lang, "/catalog") } : {}),
      images: [
        {
          url: versionedOgImage("/og", title),
          width: 1200,
          height: 630,
          alt: title,
        },
      ],
    },
  };
};

export default async function CatalogPage({ params }: CatalogPageProps) {
  const { lang } = await params;
  const stats = getCatalogStats();
  const initialRoutines = getInitialCatalogRoutines();

  return (
    <CatalogBrowser
      stats={stats}
      initialRoutines={initialRoutines}
      catalogHref={getLocalizedPath(lang, "/catalog")}
      docsCatalogHref={getLocalizedPath(lang, "/docs/catalog")}
    />
  );
}
