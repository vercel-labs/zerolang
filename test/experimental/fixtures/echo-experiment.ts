/**
 * A fixture experiment for the framework tests. It is not in the registry, so the CLI
 * this repository builds never answers to it. The tests hand it to the registry functions
 * directly, which is how the framework's dispatch and help paths are covered while no
 * real experiment ships.
 */
import type { ExperimentalFeature } from "../../../src/experimental/registry.ts";

export const ECHO: ExperimentalFeature = {
  name: "echo",
  summary: "fixture experiment that repeats its arguments",
  commands: [
    {
      name: "echo",
      summary: "print the arguments it was given as JSON",
      run: (args) => ({
        status: 0,
        report: { ok: true, code: "echoed", args: args.slice() },
        text: null,
        error: "",
      }),
    },
    {
      name: "echo-text",
      summary: "print the arguments it was given as text",
      run: (args) => ({
        status: 0,
        report: null,
        text: args.join(" "),
        error: "",
      }),
    },
    {
      name: "echo-refuse",
      summary: "report a rejected input",
      run: () => ({
        status: 1,
        report: { ok: false, code: "rejected", message: "the fixture rejects this" },
        text: null,
        error: "",
      }),
    },
  ],
};

/** A second experiment, so the tests can check that features merge and keep registry order. */
export const PING: ExperimentalFeature = {
  name: "ping",
  summary: "fixture experiment that answers with its name",
  commands: [
    {
      name: "ping",
      summary: "print the feature name",
      run: () => ({
        status: 0,
        report: { ok: true, code: "pong" },
        text: null,
        error: "",
      }),
    },
  ],
};

/** The registry the tests run against, in this order. */
export const FIXTURES: readonly ExperimentalFeature[] = [ECHO, PING];
