# Experimental features

`zero` can carry commands that are not part of the stable command line. An experimental
command answers only when the caller opts in. It prints the same JSON the stable commands
print, and it may change or be removed at any time.

## Turning one on

Name the feature on the command line, before or after the command:

```sh
zero --experimental=<name> <command>
zero <command> --experimental=<name>
```

The `=` is required. A bare `--experimental` is a usage error.

One flag can name several features, and the flag can be repeated:

```sh
zero --experimental=one,two --experimental=three <command>
```

The environment variable `ZERO_EXPERIMENTAL` names the same features:

```sh
ZERO_EXPERIMENTAL=one,two zero <command>
```

Both sources merge. Names are trimmed, empty items are ignored, and a name given twice
counts once. There is no wildcard: a name the build does not hold is a usage error.

A usage error exits 2 and prints one JSON line on stderr. An unknown name:

```json
{"ok":false,"code":"usage","message":"unknown experimental feature: paint"}
```

A flag with no value:

```json
{"ok":false,"code":"usage","message":"--experimental needs a value: --experimental=<name>"}
```

## Without an opt-in

The command line is the one that shipped before experiments existed.

- `zero --help`, `zero --help --json`, `zero --version`, and `zero --version --json`
  print the same bytes.
- `ALL_COMMANDS` and `EVALUATOR_COMMANDS` do not change.
- An experimental command is an unknown command, and exits 2 with
  `{"ok":false,"error":"unknown-command","command":"<name>"}`.

## The help message with an opt-in

The text help ends with an `Experimental:` section that lists the commands of every
feature that is on, followed by a notice that they may change or be removed without a
major version change.

`--help --json` keeps `commands` as the stable list and adds an `experimental` array:

```json
{
  "name": "zero",
  "version": "0.14.1",
  "commands": ["--version", "--help", "..."],
  "experimental": [{ "name": "<name>", "summary": "<one line>", "commands": ["<command>"] }]
}
```

`--version` does not change.

## The JSON contract

An experimental command keeps the contract every other command keeps: a report on
stdout, one JSON error on stderr, and an exit status of 0 for success, 1 for a rejected
input, or 2 for a usage error.

Its report carries one more field, `experimental`, with the feature name:

```json
{"ok":true,"code":"<code>","experimental":"<name>"}
```

The framework adds the field, so a command cannot leave it out.

## Layout

| Path | What it holds |
| --- | --- |
| `src/cli.ts` | reads the opt-in, checks experimental commands first, and is the only shipped module outside `src/experimental/` that imports it |
| `src/experimental/registry.ts` | the feature list, the opt-in parser, the dispatch, and the help additions |
| `src/experimental/<name>/` | one experiment |
| `test/experimental/` | the framework tests and the fixture experiment |
| `scripts/check-experimental-isolation.ts` | the isolation check `pnpm run check:experimental` runs, and CI runs before the build |

## Adding an experiment

1. Write the commands in `src/experimental/<name>/index.ts`. A command returns an
   `ExperimentalResult` with its status, its report, its text, and its error. It writes
   nothing itself.
2. Import it in `src/experimental/registry.ts` with a static import and add it to
   `EXPERIMENTAL_FEATURES`. `scriptc build --strict` compiles the whole graph, so a static
   import is what the build follows.
3. Import types from `registry.ts` with `import type` when the experiment needs them.

Two rules keep experimental code out of the stable surface:

- No file under `src/` outside `src/cli.ts` and `src/experimental/` imports experimental
  code.
- An experiment imports nothing from another experiment.

`pnpm run check:experimental` reads every `.ts` file under `src/` and fails on either
rule. Tests are not shipped and may import the registry directly.

## This version

This version ships two experimental features:

- `hex-index`: read-only `index`, `search`, and `slice` commands plus `--scope` output filtering on check commands (`docs/experimental/hex-index.md`).
- `prove`: check, render, and concretely evaluate `zerolang-spec-v1` routine specifications (`docs/experimental/prove.md`).
