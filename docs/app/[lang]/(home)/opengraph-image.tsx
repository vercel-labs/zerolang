import { createOpenGraphImage } from "@/lib/geistdocs/og";

export const alt = "Geistdocs documentation platform";
export const contentType = "image/png";
export const size = {
  height: 630,
  width: 1200,
};

const OpenGraphImage = () =>
  createOpenGraphImage(
    "Geistdocs",
    "Package-backed documentation sites for people and agents"
  );

export default OpenGraphImage;
