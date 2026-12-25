import {
  defineGeistdocsSourceConfig,
  geistShikiTheme,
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

const baseConfig = defineGeistdocsSourceConfig({
  mdxOptions: {
    rehypeCodeOptions: {
      themes: { light: geistShikiTheme },
      transformers: [
        {
          name: "zerolang:examples",
          pre(node) {
            if (this.options.lang === "markdown" || this.options.lang === "md") {
              node.properties["data-markdown"] = this.source;
            }
          },
          line(node, number) {
            if (this.options.lang !== "diff") return;
            const line = this.source.split("\n")[number - 1];
            if (/^(---|\+\+\+)\s/.test(line)) node.properties["data-diff"] = "file";
            else if (line.startsWith("@@")) node.properties["data-diff"] = "hunk";
            else if (line.startsWith("-")) node.properties["data-diff"] = "removed";
            else if (line.startsWith("+")) node.properties["data-diff"] = "added";
          },
        },
      ],
    },
  },
});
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
