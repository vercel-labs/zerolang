/**
 * Built-in pure-TypeScript AArch64 (`linux-aarch64`) emulator.
 */
export {
  runArm64ElfEmu,
  runArm64LeafEmu,
  type Arm64CoverageSink,
  type EmuElfOptions,
  type EmuLeafOptions,
  type EmuLimits,
  type EmuReply,
  type EmuWatchpoint,
} from "./runner.ts";
export { parseDeclaredArm64Syscalls, type DeclaredSyscallsResult } from "./syscall.ts";
export { FPCR_FZ } from "./state.ts";
