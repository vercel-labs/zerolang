# Experimental features

`zero` carries opt-in commands that are not part of the stable command line. An experimental command
answers only when the caller opts in. It prints the same JSON format the stable commands print, and
it may change or be removed without a major release.

## Quick start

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

Both sources merge. Names are trimmed, empty items are ignored, and a name given twice counts once.
There is no wildcard: a name the build does not hold is a usage error.

A usage error exits 2 and prints one JSON line on stderr. An unknown name:

```json
{"ok":false,"code":"usage","message":"unknown experimental feature: paint"}
```

A flag with no value:

```json
{"ok":false,"code":"usage","message":"--experimental needs a value: --experimental=<name>"}
```

## Shipped experiments

Two experimental features are included:

- `hex-index`: read-only `index`, `search`, and `slice` commands over `.hex` files across
  `linux-x86_64`, `linux-aarch64`, `wasm32`, and `wasm64`, plus `--scope` output filtering on check
  commands (`docs/experimental/hex-index.md`).
- `prove`: check, render, concretely evaluate, and prove `zerolang-spec-v1` routine specifications
  for `linux-x86_64`, `linux-aarch64`, `wasm32`, and `wasm64` (`docs/experimental/prove.md`).

## Without an opt-in

The stable command line is unchanged:

- `zero --help`, `zero --help --json`, `zero --version`, and `zero --version --json` print the
  stable surface only.
- An experimental command is treated as an unknown command and exits 2 with
  `{"ok":false,"error":"unknown-command","command":"<name>"}`.

## Help output with an opt-in

The text help ends with an `Experimental:` section that lists the commands of every enabled feature,
followed by a notice that they may change or be removed.

`--help --json` keeps `commands` as the stable list and adds an `experimental` array:

```json
{
  "name": "zero",
  "version": "<version>",
  "commands": ["--version", "--help", "..."],
  "experimental": [{ "name": "<name>", "summary": "<one line>", "commands": ["<command>"] }]
}
```

`--version` does not change.

## JSON contract

An experimental command keeps the contract every other command keeps: a report on stdout, one JSON
error on stderr, and an exit status of 0 for success, 1 for a rejected input, or 2 for a usage
error.

Its report carries an `experimental` field with the feature name:

```json
{"ok":true,"code":"<code>","experimental":"<name>"}
```

The framework adds the field so a command cannot omit it.

## Isolation check

Two rules keep experimental code out of the stable surface:

- No shipped module outside the CLI entry point and the experimental modules imports experimental
  code.
- An experiment imports nothing from another experiment.

Run `pnpm run check:experimental` to check both rules.
