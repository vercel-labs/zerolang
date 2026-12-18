/**
 * The arm64 emulator backend: a way to run hand-written arm64 code on an x86-64 host.
 *
 * Two emulators sit behind one interface. Unicorn runs a raw leaf, and it also carries the
 * trace and the debug slots, because it decodes and executes one instruction at a time.
 * `qemu-aarch64` runs a whole static ELF64 image, which is what a leaf wrapped in a
 * container and a standalone program both are.
 *
 * This is lab equipment and a dev-only dependency. Nothing here is imported by `src/`, so
 * nothing here reaches `dist/zero`: a host that has no Unicorn and no `qemu-aarch64` still
 * builds and ships exactly what it built before, and every run says which emulator and
 * which sandbox produced it. The backend refuses a run when its emulator is missing rather
 * than falling back to the host, so a report never mixes a native run with an emulated one.
 *
 * A guest runs in a network namespace with no host privileges when the host allows
 * unprivileged user namespaces, under a wall-clock timeout, in a fresh directory, and with
 * the emulator's own limits. The run record carries the sandbox that was in force.
 */
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

/** The stamp every result from this backend carries. */
export const EMU_BACKEND: string = "emu";

export const DEFAULT_LEAF_STEPS: number = 10_000;
export const DEFAULT_TIMEOUT_MS: number = 5_000;
export const DEFAULT_STDOUT_CAP: number = 64 * 1024;

/** The reply buffer the Python runner may write; its trace is the only large field. */
const RUNNER_MAX_BUFFER: number = 32 * 1024 * 1024;

/* The runner ships beside this module, so its path does not depend on the working
 * directory. `scriptc` never compiles this file, and the test that uses it is the only
 * importer. */
const MODULE_URL: string = import.meta.url;
const RUNNER_PATH: string = join(
  dirname(MODULE_URL.startsWith("file://") ? decodeURIComponent(MODULE_URL.slice("file://".length)) : MODULE_URL),
  "unicorn-runner.py",
);

export type EmuTool = {
  name: string;
  available: boolean;
  path: string;
  version: string;
  /** Why the probe failed, or empty when it succeeded. */
  detail: string;
};

export type EmuProbe = {
  unicorn: EmuTool;
  qemu: EmuTool;
  /** `unshare` or `none`: the isolation a run would use on this host. */
  sandbox: string;
};

function firstLine(text: string): string {
  const at: number = text.indexOf("\n");
  return (at < 0 ? text : text.slice(0, at)).trim();
}

let cachedProbe: EmuProbe | null = null;

/**
 * Ask the host what it has, once per process. Both tools are probed by running them, which
 * costs a process each, and a run's answer cannot change while the process lives.
 */
export function probeEmulators(): EmuProbe {
  if (cachedProbe !== null) return cachedProbe;
  cachedProbe = probeTools();
  return cachedProbe;
}

function probeTools(): EmuProbe {
  const python: SpawnSyncReturns<string> = spawnSync(
    "python3",
    ["-c", "import unicorn; print(unicorn.__version__)"],
    { encoding: "utf8", timeout: 30_000 },
  );
  const unicornVersion: string = firstLine(python.stdout ?? "");
  const unicorn: EmuTool = {
    name: "unicorn",
    available: python.status === 0,
    path: "python3",
    version: unicornVersion,
    detail: python.status === 0 ? "" : firstLine(python.stderr ?? "") || "python3 has no unicorn module",
  };

  const qemu: SpawnSyncReturns<string> = spawnSync("qemu-aarch64", ["--version"], {
    encoding: "utf8",
    timeout: 30_000,
  });
  const qemuTool: EmuTool = {
    name: "qemu-aarch64",
    available: qemu.status === 0,
    path: "qemu-aarch64",
    version: firstLine(qemu.stdout ?? ""),
    detail: qemu.status === 0 ? "" : "qemu-aarch64 is not on PATH",
  };

  return { unicorn, qemu: qemuTool, sandbox: detectSandbox() };
}

/** One line naming what is missing, for a test's skip reason. */
export function emulatorsMissing(probe: EmuProbe): string {
  const missing: string[] = [];
  if (!probe.unicorn.available) missing.push("unicorn (" + probe.unicorn.detail + ")");
  if (!probe.qemu.available) missing.push("qemu-aarch64 (" + probe.qemu.detail + ")");
  return missing.join(", ");
}

export type Sandbox = { kind: string; file: string; prefix: string[] };

let cachedSandbox: Sandbox | null = null;

/**
 * The isolation this host can give a guest. A user and network namespace needs no
 * privilege on a host that allows unprivileged user namespaces, and it is refused there
 * rather than run without one. `none` is reported as such, so a result never claims an
 * isolation the run did not have.
 */
export function detectSandbox(): string {
  return sandboxFor().kind;
}

function sandboxFor(): Sandbox {
  if (cachedSandbox !== null) return cachedSandbox;
  const unshare: SpawnSyncReturns<string> = spawnSync("unshare", ["-Urn", "--", "/bin/true"], {
    encoding: "utf8",
    timeout: 30_000,
  });
  if (unshare.status === 0) {
    cachedSandbox = { kind: "unshare", file: "unshare", prefix: ["-Urn", "--"] };
    return cachedSandbox;
  }
  cachedSandbox = { kind: "none", file: "", prefix: [] };
  return cachedSandbox;
}

/**
 * Why a guest run cannot start on this host, or null when it can. A host that refuses
 * `unshare -Urn` gives a guest no user namespace, and running it anyway would report an
 * isolation the run did not have, so both runners refuse instead of spawning.
 */
export function sandboxRefusal(sandbox: Sandbox): string | null {
  if (sandbox.kind === "none") {
    return "unshare -Urn is refused on this host, so a guest run gets no user namespace";
  }
  return null;
}

/** Runs the next call with a fixed sandbox, so a test can exercise a host without one. */
export function useSandboxForTest(sandbox: Sandbox | null): void {
  cachedSandbox = sandbox;
}

function hex(bytes: Uint8Array): string {
  let out: string = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export type WatchSlot = {
  /** Address to watch inside the leaf's data buffer. */
  addr: number;
  /** Bytes covered, 1 by default. */
  size?: number;
  /** `w` for a store, `r` for a load, `rw` for either. */
  access?: "w" | "r" | "rw";
};

export type LeafRequest = {
  /** Raw arm64 instructions, four bytes each. */
  code: Uint8Array;
  /** The buffer: `x0` is its address and `x1` is its length. */
  input: Uint8Array;
  maxSteps: number;
  timeoutMs: number;
  /** Record the registers before every instruction. */
  trace?: boolean;
  /** Image offsets to stop at before their instruction runs. */
  breaks?: readonly number[];
  /** Addresses inside the buffer to stop on. */
  watch?: readonly WatchSlot[];
};

export type EmuStop = {
  /** `breakpoint` stops before its instruction, a watch stop after it. */
  kind: "breakpoint" | "watch-write" | "watch-read";
  /** The instruction the guest stopped at. */
  pc: string;
  /** Image offset of `pc`, or null when it is outside the code. */
  offset: number | null;
  /** The watched address for a watch stop, or 0 for a breakpoint. */
  addr: number;
  /** How many bytes the access covered. */
  size: number;
  /** The registers at the stop, read before the instruction at `pc` ran. */
  registers: { x0: string; x1: string; x2: string; x3: string; sp: string; nzcv: string };
};

export type EmuTraceStep = {
  offset: number;
  pc: string;
  x0: string;
  x1: string;
  x2: string;
  x3: string;
  sp: string;
  nzcv: string;
};

export type EmuOutcome = "returned" | "stopped" | "trap" | "fault" | "step-limit" | "timeout" | "setup";

export type LeafRun = {
  backend: string;
  emulator: string;
  ok: boolean;
  outcome: EmuOutcome;
  /** `x0` on the stop, as a 64-bit hex string. */
  result: string;
  /** The same value as a signed decimal. */
  resultDec: string;
  /** The low eight bits, which is the status a shell would report for the same value. */
  exit: number;
  steps: number;
  trace: EmuTraceStep[];
  traceTruncated: boolean;
  /** The data buffer after the run, as lowercase hex. */
  memory: string;
  stops: EmuStop[];
  sandbox: string;
  wallUs: number;
  error: string;
  detail: string;
};

function emptyLeafRun(emulator: string, sandbox: string): LeafRun {
  return {
    backend: EMU_BACKEND,
    emulator,
    ok: false,
    outcome: "setup",
    result: "0x0",
    resultDec: "0",
    exit: 0,
    steps: 0,
    trace: [],
    traceTruncated: false,
    memory: "",
    stops: [],
    sandbox,
    wallUs: 0,
    error: "",
    detail: "",
  };
}

type LeafReply = {
  ok: boolean;
  outcome: string;
  result: string;
  resultDec: string;
  exit: number;
  steps: number;
  trace: EmuTraceStep[];
  traceTruncated: boolean;
  memory: string;
  stops: EmuStop[];
  detail: string;
};

function isOutcome(value: string): boolean {
  return (
    value === "returned" ||
    value === "stopped" ||
    value === "trap" ||
    value === "fault" ||
    value === "step-limit" ||
    value === "timeout"
  );
}

/** One runner reply, or null when the runner did not produce the shape it promises. */
export function parseLeafReply(text: string): LeafReply | null {
  const trimmed: string = text.trim();
  if (trimmed.length === 0) return null;
  let raw: LeafReply;
  try {
    raw = JSON.parse(trimmed) as LeafReply;
  } catch {
    return null;
  }
  if (typeof raw.outcome !== "string" || !isOutcome(raw.outcome)) return null;
  if (typeof raw.ok !== "boolean" || typeof raw.result !== "string") return null;
  if (typeof raw.exit !== "number" || typeof raw.steps !== "number") return null;
  if (!Array.isArray(raw.trace) || !Array.isArray(raw.stops)) return null;
  return raw;
}

/**
 * Run one leaf under Unicorn. The runner is a separate process with the request on its
 * standard input, so no emulator state survives a run and a crash in the runner is a
 * refused run rather than a failed test process.
 */
export function runArm64Leaf(request: LeafRequest): LeafRun {
  const sandbox: Sandbox = sandboxFor();
  const probe: EmuProbe = probeEmulators();
  const reply: LeafRun = emptyLeafRun("unicorn", sandbox.kind);
  const refused: string | null = sandboxRefusal(sandbox);
  if (refused !== null) {
    reply.error = "sandbox-unavailable";
    reply.detail = refused;
    return reply;
  }
  if (!probe.unicorn.available) {
    reply.error = "unicorn-missing";
    reply.detail = probe.unicorn.detail;
    return reply;
  }
  const payload: string = JSON.stringify({
    code: hex(request.code),
    input: hex(request.input),
    max_steps: request.maxSteps,
    timeout_us: Math.max(1, Math.trunc(request.timeoutMs)) * 1000,
    trace: request.trace === true,
    breaks: request.breaks === undefined ? [] : Array.from(request.breaks),
    watch: request.watch === undefined ? [] : request.watch,
  });
  const started: number = Date.now();
  const result: SpawnSyncReturns<string> = spawnSync(
    sandbox.file,
    sandbox.prefix.concat(["python3", RUNNER_PATH]),
    {
      input: payload,
      encoding: "utf8",
      timeout: request.timeoutMs,
      maxBuffer: RUNNER_MAX_BUFFER,
    },
  );
  reply.wallUs = (Date.now() - started) * 1000;
  if (result.error !== undefined && result.error.message.includes("ETIMEDOUT")) {
    reply.outcome = "timeout";
    reply.detail = "the run exceeded " + String(request.timeoutMs) + " ms";
    return reply;
  }
  const parsed: LeafReply | null = parseLeafReply(result.stdout ?? "");
  if (parsed === null) {
    reply.error = "runner-reply";
    reply.detail = firstLine(result.stderr ?? "") || "the runner printed no reply";
    return reply;
  }
  reply.ok = parsed.ok;
  reply.outcome = parsed.outcome as EmuOutcome;
  reply.result = parsed.result;
  reply.resultDec = parsed.resultDec;
  reply.exit = parsed.exit;
  reply.steps = parsed.steps;
  reply.trace = parsed.trace;
  reply.traceTruncated = parsed.traceTruncated === true;
  reply.memory = parsed.memory;
  reply.stops = parsed.stops;
  reply.detail = parsed.detail;
  return reply;
}

export type ElfRequest = {
  /** A static ELF64 image for `EM_AARCH64`. */
  elf: Uint8Array;
  timeoutMs: number;
  stdoutCap?: number;
};

export type ElfOutcome = "exited" | "signal" | "timeout" | "setup";

export type ElfRun = {
  backend: string;
  emulator: string;
  ok: boolean;
  outcome: ElfOutcome;
  exit: number;
  signal: number | null;
  /** Standard output as lowercase hex. */
  stdout: string;
  /** Standard error as text, since it carries the emulator's own messages. */
  stderr: string;
  stdoutTruncated: boolean;
  sandbox: string;
  wallUs: number;
  error: string;
  detail: string;
};

function emptyElfRun(sandbox: string): ElfRun {
  return {
    backend: EMU_BACKEND,
    emulator: "qemu-aarch64",
    ok: false,
    outcome: "setup",
    exit: 0,
    signal: null,
    stdout: "",
    stderr: "",
    stdoutTruncated: false,
    sandbox,
    wallUs: 0,
    error: "",
    detail: "",
  };
}

/**
 * Run one static ELF64 image under `qemu-aarch64`.
 *
 * qemu refuses an image it cannot execute, and the permission check is on the file the
 * image was written to, so the copy is made executable before it is run. The image lives
 * in a fresh directory that is removed before this returns.
 */
export function runArm64Elf(request: ElfRequest): ElfRun {
  const sandbox: Sandbox = sandboxFor();
  const probe: EmuProbe = probeEmulators();
  const reply: ElfRun = emptyElfRun(sandbox.kind);
  const refused: string | null = sandboxRefusal(sandbox);
  if (refused !== null) {
    reply.error = "sandbox-unavailable";
    reply.detail = refused;
    return reply;
  }
  if (!probe.qemu.available) {
    reply.error = "qemu-missing";
    reply.detail = probe.qemu.detail;
    return reply;
  }
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-arm64-"));
  const path: string = join(dir, "image.elf");
  writeFileSync(path, request.elf);
  chmodSync(path, 0o755);
  const started: number = Date.now();
  const cap: number = Math.max(0, Math.trunc(request.stdoutCap ?? DEFAULT_STDOUT_CAP));
  const result: SpawnSyncReturns<Buffer> = spawnSync(sandbox.file, sandbox.prefix.concat(["qemu-aarch64", path]), {
    timeout: request.timeoutMs,
    maxBuffer: cap * 2 + 1024 * 1024,
    cwd: dir,
  });
  reply.wallUs = (Date.now() - started) * 1000;
  rmSync(dir, { recursive: true, force: true });

  const output: Uint8Array = result.stdout ?? new Uint8Array(0);
  reply.stdout = hex(output.subarray(0, cap));
  reply.stdoutTruncated = output.length > cap;
  reply.stderr = firstLine(new TextDecoder().decode(result.stderr ?? new Uint8Array(0)));
  if (result.error !== undefined && result.error.message.includes("ETIMEDOUT")) {
    reply.outcome = "timeout";
    reply.detail = "the run exceeded " + String(request.timeoutMs) + " ms";
    return reply;
  }
  if (result.signal !== null) {
    reply.outcome = "signal";
    reply.signal = processSignalNumber(result.signal);
    reply.detail = "the emulator was killed by " + String(result.signal);
    return reply;
  }
  reply.exit = result.status ?? -1;
  reply.outcome = "exited";
  reply.ok = true;
  return reply;
}

/** The number for a signal name, so a report never depends on this host's spelling. */
function processSignalNumber(name: string): number | null {
  const numbers: Record<string, number> = {
    SIGHUP: 1,
    SIGINT: 2,
    SIGQUIT: 3,
    SIGILL: 4,
    SIGTRAP: 5,
    SIGABRT: 6,
    SIGBUS: 7,
    SIGFPE: 8,
    SIGKILL: 9,
    SIGSEGV: 11,
    SIGTERM: 15,
    SIGSYS: 31,
  };
  const found: number | undefined = numbers[name];
  return found === undefined ? null : found;
}
