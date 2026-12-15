import { renderLabsOg } from "./labs-og";

const HOME_TITLE = "The toolchain for agent-written machine code";

export async function GET() {
  return renderLabsOg({
    product: "zerolang",
    title: HOME_TITLE,
  });
}
