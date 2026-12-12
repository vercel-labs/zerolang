/**
 * `zerolang-eval` — the evaluator, verifier, and benchmark harness for zerolang artifacts.
 *
 * The same source runs under Node for development and is built with
 * `scriptc --strict` for the shipped binary. Both must agree exactly on every
 * argument, every byte of output, and every exit code.
 */

const NAME: string = "zerolang-eval";
const VERSION: string = "0.10.0";
const TARGET: string = "linux-x86_64";
const LEAF_ABI: string = "zerolang-leaf-v1";
const CONTRACT: string = "v1";

const EXIT_OK: number = 0;
const EXIT_USAGE: number = 2;

const USAGE: string = [
  `${NAME} ${VERSION} — evaluator and verifier for zerolang artifacts`,
  "",
  "Usage:",
  `  ${NAME} --version [--json]   evaluator version, target profile, and contract`,
  `  ${NAME} --help    [--json]   this message, or the command list as JSON`,
  "",
  "Every command accepts --json for agent clients. Exit status is 0 on success,",
  `and ${EXIT_USAGE} for an unknown command or a missing command.`,
].join("\n");

function versionReport(): string {
  return JSON.stringify({
    name: NAME,
    version: VERSION,
    target: TARGET,
    leafAbi: LEAF_ABI,
    contract: CONTRACT,
  });
}

function helpReport(): string {
  return JSON.stringify({
    name: NAME,
    version: VERSION,
    commands: ["--version", "--help"],
  });
}

function main(argv: readonly string[]): number {
  const args: readonly string[] = argv.slice(2);
  const wantsJson: boolean = args.includes("--json");
  const command: string = args.length > 0 ? (args[0] as string) : "";

  if (command === "--version" || command === "-v" || command === "version") {
    process.stdout.write((wantsJson ? versionReport() : `${NAME} ${VERSION} (${TARGET})`) + "\n");
    return EXIT_OK;
  }

  if (command === "--help" || command === "-h" || command === "help") {
    process.stdout.write((wantsJson ? helpReport() : USAGE) + "\n");
    return EXIT_OK;
  }

  if (command === "") {
    process.stderr.write(`${NAME}: no command given\n\n${USAGE}\n`);
    return EXIT_USAGE;
  }

  process.stderr.write(
    JSON.stringify({ ok: false, error: "unknown-command", command }) + "\n",
  );
  return EXIT_USAGE;
}

process.exitCode = main(process.argv);
