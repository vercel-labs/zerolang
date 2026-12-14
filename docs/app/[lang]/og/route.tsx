import { renderLabsOg } from "./labs-og";

const HOME_TITLE = "Programs written directly in machine code";
const HOME_DESCRIPTION =
  "A development system for agents writing programs as hex machine code, with every edit verified.";

export async function GET() {
  return renderLabsOg({
    product: "zerolang",
    title: HOME_TITLE,
    description: HOME_DESCRIPTION,
  });
}
