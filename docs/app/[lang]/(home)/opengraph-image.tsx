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
    "Programs written directly as hex machine code, checked by a verifier"
  );

export default OpenGraphImage;
