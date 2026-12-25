import { createOpenGraphImage } from "@/lib/geistdocs/og";

export const alt = "zerolang documentation";
export const contentType = "image/png";
export const size = {
  height: 630,
  width: 1200,
};

const OpenGraphImage = () =>
  createOpenGraphImage(
    "zerolang",
    "Machine code tools and conventions"
  );

export default OpenGraphImage;
