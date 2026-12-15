import { MobileDocsBar } from "@vercel/geistdocs/mobile-docs-bar";
import { createDocsPage } from "@vercel/geistdocs/pages/docs";
import { getMDXComponents } from "@/components/geistdocs/mdx-components";
import { config } from "@/lib/geistdocs/config";
import { geistdocsSource } from "@/lib/geistdocs/source";
import { versionedOgImage } from "@/lib/og-version";

const docsPage = createDocsPage({
  config,
  mdx: ({ link }) => getMDXComponents({ a: link }),
  openGraph: {
    images: true,
  },
  metadata: ({ metadata, page }) => {
    const title = page.data.title ?? config.title;
    const image = versionedOgImage(
      geistdocsSource.getPageImage(page).url,
      title
    );

    return {
      ...metadata,
      openGraph: {
        ...metadata.openGraph,
        images: image,
      },
      twitter: {
        card: "summary_large_image",
        title,
        description: page.data.description,
        images: [image],
      },
    };
  },
  source: geistdocsSource,
  tableOfContentPopover: {
    enabled: false,
  },
  renderTopMarkdown: false,
  renderTop: ({ data }) => <MobileDocsBar toc={data.toc} />,
});

export default docsPage.Page;
export const generateStaticParams = docsPage.generateStaticParams;
export const generateMetadata = docsPage.generateMetadata;
