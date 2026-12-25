/**
 * Opt-in `--experimental=xplat` CLI adapter.
 *
 * Bridges the isolated `src/xplat/` portable toolchain into `zero`'s experimental command
 * surface without changing default `zero --help`, `skills/zerolang/SKILL.md`, or any Linux
 * default command. Loads `../../xplat/cli-xplat.ts` lazily inside `runAsync` so default
 * Linux CLI startup (`zero --version`, `verify-leaf`, etc.) incurs zero xplat import cost.
 */
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";
import type { XplatCliOutcome } from "../../xplat/cli-xplat.ts";

function toExperimental(out: XplatCliOutcome): ExperimentalResult {
  return {
    status: out.status,
    report: null,
    json: out.json,
    text: out.text,
    error: out.error,
  };
}

function syncUnavailable(command: string): ExperimentalResult {
  return {
    status: 2,
    report: null,
    json: null,
    text: null,
    error:
      JSON.stringify({
        ok: false,
        code: "usage",
        message: `${command} must be invoked via async CLI dispatch`,
      }) + "\n",
  };
}

export const XPLAT_FEATURE: ExperimentalFeature = {
  name: "xplat",
  summary: "Verify, pack, run, test, and qualify OS-free portable cores across Linux, macOS, and Windows",
  commands: [
    {
      name: "xplat-abi",
      summary: "print host-abi slot offsets, flags, errno codes, and HostContext layout",
      run: () => syncUnavailable("xplat-abi"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatAbiCommand(args));
      },
    },
    {
      name: "xplat-verify",
      summary: "verify an OS-free .hex core (verifyCore + write-safety) and compute verified_subject_digest",
      run: () => syncUnavailable("xplat-verify"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatVerifyCommand(args));
      },
    },
    {
      name: "xplat-pack",
      summary: "pack a verified OS-free .hex core into a native ELF64, Mach-O 64, or PE32+ executable",
      run: () => syncUnavailable("xplat-pack"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatPackCommand(args));
      },
    },
    {
      name: "xplat-verify-image",
      summary: "verify a packed native container by exact byte-for-byte re-derivation",
      run: () => syncUnavailable("xplat-verify-image"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatVerifyImageCommand(args));
      },
    },
    {
      name: "xplat-run",
      summary: "run a verified portable .hex core natively or in the arm64 virtual host",
      run: () => syncUnavailable("xplat-run"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatRunCommand(args));
      },
    },
    {
      name: "xplat-test",
      summary: "run a JSON case suite against a verified portable .hex core",
      run: () => syncUnavailable("xplat-test"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatTestCommand(args));
      },
    },
    {
      name: "xplat-qualify",
      summary: "qualify eligible native self_verified catalog bundles under verify-core",
      run: () => syncUnavailable("xplat-qualify"),
      runAsync: async (args) => {
        const mod = await import("../../xplat/cli-xplat.ts");
        return toExperimental(mod.runXplatQualifyCommand(args));
      },
    },
  ],
};
