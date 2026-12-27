/**
 * AArch64 CPU register file and step status constants for the built-in emulator.
 */
import type { TraceStep } from "../../host/protocol.ts";
import { ARITH_OUT, addrToU64, formatHex64, u64ToAddr } from "./arith.ts";

export const STEP_OK: number = 0;
export const STEP_SVC: number = 1;
export const STEP_BRK: number = 2;
export const STEP_FAULT: number = 3;
export const STEP_ILL: number = 4;

export const SIGILL: number = 4;
export const SIGTRAP: number = 5;

/** ARMv8-A `FPCR.FZ` (bit 24): flush subnormal FP inputs and outputs to signed zero. */
export const FPCR_FZ: number = 1 << 24;

export const REG_NAMES_ARM64: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

export class Arm64Cpu {
  /** Low 32 bits of `x0..x30` (indices 0..30) and `sp` (index 31). */
  public readonly xLo: Uint32Array = new Uint32Array(32);
  /** High 32 bits of `x0..x30` (indices 0..30) and `sp` (index 31). */
  public readonly xHi: Uint32Array = new Uint32Array(32);
  /** 32 × 128-bit SIMD/FP registers (`v0..v31`), 4 little-endian u32 words each. */
  public readonly v: Uint32Array = new Uint32Array(128);
  /** Current instruction address as `(pcLo, pcHi)`. */
  public pcLo: number = 0;
  public pcHi: number = 0;
  /** PSTATE NZCV flags (bits 31..28). */
  public nzcv: number = 0;
  /** Floating-Point Control Register (`FPCR`; bit 24 = `FPCR_FZ` flush-to-zero). */
  public fpcr: number = 0;
  /** User-space TLS pointer `tpidr_el0`. */
  public tpidrLo: number = 0;
  public tpidrHi: number = 0;
  /** Local exclusive monitor flag for `ldxr`/`stxr`. */
  public exclusiveValid: boolean = false;
  /** Immediate payload for `STEP_SVC` / `STEP_BRK`. */
  public lastImm: number = 0;
  /** Fault details when `stepCpu` returns `STEP_FAULT` or `STEP_ILL`. */
  public faultSignal: number = 0;
  public faultCode: number = 0;
  public faultAddr: number = 0;
  /** Last conditional branch decision (`-1` none, `0` fallthrough, `1` taken). */
  public lastBranchDecision: number = -1;
  /** Last call target address from `BL` or `BLR`, or `-1` when not a call. */
  public lastCallTarget: number = -1;
  /** True only when the immediately preceding instruction was `RET`, `RETAA`, or `RETAB`. */
  public lastInsnWasRet: boolean = false;

  public getPc(): number {
    return u64ToAddr(this.pcLo, this.pcHi);
  }

  public setPc(addr: number): void {
    addrToU64(addr);
    this.pcLo = ARITH_OUT[0] as number;
    this.pcHi = ARITH_OUT[1] as number;
  }

  public getRegLo(reg: number, useSp: boolean): number {
    const r: number = reg & 31;
    if (r === 31 && !useSp) return 0;
    return this.xLo[r] as number;
  }

  public getRegHi(reg: number, useSp: boolean): number {
    const r: number = reg & 31;
    if (r === 31 && !useSp) return 0;
    return this.xHi[r] as number;
  }

  public getRegAddr(reg: number, useSp: boolean): number {
    const r: number = reg & 31;
    if (r === 31 && !useSp) return 0;
    return u64ToAddr(this.xLo[r] as number, this.xHi[r] as number);
  }

  public setReg(reg: number, lo: number, hi: number, is64: boolean, useSp: boolean): void {
    const r: number = reg & 31;
    if (r === 31 && !useSp) return;
    this.xLo[r] = lo >>> 0;
    this.xHi[r] = is64 ? (hi >>> 0) : 0;
  }

  public setRegAddr(reg: number, addr: number, useSp: boolean): void {
    const r: number = reg & 31;
    if (r === 31 && !useSp) return;
    addrToU64(addr);
    this.xLo[r] = ARITH_OUT[0] as number;
    this.xHi[r] = ARITH_OUT[1] as number;
  }

  public snapshotRegisters(): Record<string, string> {
    const out: Record<string, string> = {};
    for (let i = 0; i < 32; i++) {
      out[REG_NAMES_ARM64[i] as string] = formatHex64(this.xLo[i] as number, this.xHi[i] as number);
    }
    return out;
  }

  /** Captures one trace step matching `native/guest-arch-arm64.h`'s `STEP_NAMES`. */
  public snapshotTraceStep(offset: number): TraceStep {
    return {
      offset,
      x0: formatHex64(this.xLo[0] as number, this.xHi[0] as number),
      x1: formatHex64(this.xLo[1] as number, this.xHi[1] as number),
      x2: formatHex64(this.xLo[2] as number, this.xHi[2] as number),
      x3: formatHex64(this.xLo[3] as number, this.xHi[3] as number),
      x4: formatHex64(this.xLo[4] as number, this.xHi[4] as number),
      x5: formatHex64(this.xLo[5] as number, this.xHi[5] as number),
      x6: formatHex64(this.xLo[6] as number, this.xHi[6] as number),
      x7: formatHex64(this.xLo[7] as number, this.xHi[7] as number),
      sp: formatHex64(this.xLo[31] as number, this.xHi[31] as number),
      nzcv: formatHex64(this.nzcv, 0),
    };
  }
}
