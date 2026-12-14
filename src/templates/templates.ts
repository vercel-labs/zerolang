/**
 * Starting projects a program begins from.
 *
 * A template is the same artifacts the contract defines, with the range already placed,
 * the intent written, and a public suite that passes as shipped. A template carries
 * bytes an author wrote: `zero new` copies them into the project and publishes the first
 * revision. Nothing here assembles, synthesizes, or rewrites an instruction. The starter
 * leaf and its framed view are fixed text.
 */
import { parseHexInput } from "../verify/parse-hex.ts";

export type Template = {
  /** The profile name `--template` accepts. */
  name: string;
  /** One line, printed by `zero new --list`. */
  summary: string;
  /** The range the author edits. Its offset and capacity never move. */
  range_id: string;
  file_offset: number;
  capacity: number;
  /** The starter leaf, in the instruction-framed view an author reads. */
  leaf_hex: string;
  /** What the starter leaf does, in one line. */
  starter: string;
  /** `intent.md` for the project. */
  intent: string;
  /** `tests/public.json` for the project. */
  tests: string;
};

const CLI_INTENT = [
  "# Intent",
  "",
  "This program reads up to 4096 bytes of stdin and prints one integer in decimal,",
  "followed by a newline, on stdout. It exits with status 0. The envelope that reads",
  "stdin and prints the result belongs to the profile, so a change to this program is a",
  "change to the bytes of the `leaf_main` range and nothing else.",
  "",
  "Input is 0 to 4096 bytes. The program reads no more than that, allocates nothing, and",
  "finishes within 2000 ms.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with what this program prints for which input, in terms",
  "specific enough to decide edge cases.",
  "",
  "## Non-goals",
  "",
  "No arguments, no files, no network, and no output other than the one decimal line.",
  "",
  "## Rulings",
  "",
  "Empty input prints 0.",
  "",
].join("\n");

const CLI_TESTS = [
  "{",
  '  "cases": [',
  '    { "name": "empty", "stdin_hex": "", "stdout": "0\\n", "exit": 0 },',
  '    { "name": "three-bytes", "stdin_hex": "616263", "stdout": "3\\n", "exit": 0 },',
  '    { "name": "two-lines", "stdin_hex": "610a620a", "stdout": "4\\n", "exit": 0 }',
  "  ]",
  "}",
  "",
].join("\n");

/**
 * The starter leaf returns the input length. It is two instructions, and it is the
 * smallest useful leaf the verifier accepts, so the first `zero test` passes before the
 * author has written anything.
 */
const CLI_LEAF = [
  "0000: 48 89 f0         ; mov rax, rsi    ; rax = len",
  "0003: c3               ; ret",
].join("\n");

export const TEMPLATES: readonly Template[] = [
  {
    name: "cli",
    summary: "reads stdin, prints one integer: start here for a new program",
    range_id: "leaf_main",
    file_offset: 4096,
    capacity: 128,
    leaf_hex: CLI_LEAF,
    starter: "returns the input length",
    intent: CLI_INTENT,
    tests: CLI_TESTS,
  },
];

export function findTemplate(name: string): Template | null {
  for (const template of TEMPLATES) {
    if (template.name === name) {
      return template;
    }
  }
  return null;
}

/** The starter leaf's bytes, or null when the constant is not hex. */
export function templateLeaf(template: Template): number[] | null {
  const parsed = parseHexInput(template.leaf_hex);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}
