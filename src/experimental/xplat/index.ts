/**
 * Opt-in `--experimental=xplat` CLI adapter.
 *
 * Bridges the isolated `src/xplat/` portable toolchain into `zero`'s experimental command
 * surface without changing default `zero --help`, `skills/zerolang/SKILL.md`, or any Linux
 * default command.
 */
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";
import {
  runXplatAbiCommand,
  runXplatPackCommand,
  runXplatQualifyCommand,
  runXplatRunCommand,
  runXplatTestCommand,
  runXplatVerifyCommand,
  runXplatVerifyImageCommand,
  type XplatCliOutcome,
} from "../../xplat/cli-xplat.ts";

function toExperimental(out: XplatCliOutcome): ExperimentalResult {
  return {
    status: out.status,
    report: null,
    json: out.json,
    text: out.text,
    error: out.error,
  };
}

export const XPLAT_FEATURE: ExperimentalFeature = {
  name: "xplat",
  summary: "Verify, pack, run, test, and qualify OS-free portable cores across Linux, macOS, and Windows",
  commands: [
    {
      name: "xplat-abi",
      summary: "print host-abi slot offsets, flags, errno codes, and HostContext layout",
      run: (args) => toExperimental(runXplatAbiCommand(args)),
    },
    {
      name: "xplat-verify",
      summary: "verify an OS-free .hex core (verifyCore + write-safety) and compute verified_subject_digest",
      run: (args) => toExperimental(runXplatVerifyCommand(args)),
    },
    {
      name: "xplat-pack",
      summary: "pack a verified OS-free .hex core into a native ELF64, Mach-O 64, or PE32+ executable",
      run: (args) => toExperimental(runXplatPackCommand(args)),
    },
    {
      name: "xplat-verify-image",
      summary: "verify a packed native container by exact byte-for-byte re-derivation",
      run: (args) => toExperimental(runXplatVerifyImageCommand(args)),
    },
    {
      name: "xplat-run",
      summary: "run a verified portable .hex core natively or in the arm64 virtual host",
      run: (args) => toExperimental(runXplatRunCommand(args)),
    },
    {
      name: "xplat-test",
      summary: "run a JSON case suite against a verified portable .hex core",
      run: (args) => toExperimental(runXplatTestCommand(args)),
    },
    {
      name: "xplat-qualify",
      summary: "qualify eligible native self_verified catalog bundles under verify-core",
      run: (args) => toExperimental(runXplatQualifyCommand(args)),
    },
  ],
};
