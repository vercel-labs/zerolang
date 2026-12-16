import {
  defineGeistdocsSourceConfig,
  geistdocsFrontmatterSchema,
  geistdocsMetaSchema,
  resolveGeistdocsRemarkPlugins,
} from "@vercel/geistdocs/source-config";
import { remarkSteps } from "fumadocs-core/mdx-plugins";
import { defineDocs } from "fumadocs-mdx/config";

// You can customise Zod schemas for frontmatter and `meta.json` here
// see https://fumadocs.dev/docs/mdx/collections
export const docs = defineDocs({
  dir: "content/docs",
  docs: {
    schema: geistdocsFrontmatterSchema,
    postprocess: {
      includeProcessedMarkdown: true,
    },
  },
  meta: {
    schema: geistdocsMetaSchema,
  },
});

const baseConfig = defineGeistdocsSourceConfig();
const baseMdxOptions =
  typeof baseConfig.mdxOptions === "object" ? baseConfig.mdxOptions : {};

export default {
  ...baseConfig,
  mdxOptions: {
    ...baseMdxOptions,
    // Keep numbered `## 1. ...` section headings as plain headings without circled step markers.
    remarkPlugins: (
      defaults: Parameters<typeof resolveGeistdocsRemarkPlugins>[0]
    ) =>
      resolveGeistdocsRemarkPlugins(defaults).filter(
        (entry) => (Array.isArray(entry) ? entry[0] : entry) !== remarkSteps
      ),
  },
};
