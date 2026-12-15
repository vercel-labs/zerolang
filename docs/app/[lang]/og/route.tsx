import { renderLabsOg } from "./labs-og";

const HOME_TITLE = "Programs written directly in machine code";

export async function GET() {
  return renderLabsOg({
    product: "zerolang",
    title: HOME_TITLE,
  });
}
