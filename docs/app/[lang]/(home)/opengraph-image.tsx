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
    "The toolchain for agent-written machine code"
  );

export default OpenGraphImage;
