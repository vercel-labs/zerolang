import { renderLabsOg } from "./labs-og";

const HOME_TITLE = "Machine code tools and conventions";

export async function GET() {
  return renderLabsOg({
    product: "zerolang",
    title: HOME_TITLE,
  });
}
