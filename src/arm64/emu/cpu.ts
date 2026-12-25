/**
 * Core AArch64 (A64) instruction fetch, decode, and execution engine.
 *
 * Executes one 32-bit little-endian A64 instruction per `stepCpu` call against `Arm64Cpu`
 * and `EmuMemory`, checking alignment (including SP 16-byte alignment on loads/stores),
 * memory permissions, and watchpoints.
 */
import {
  ARITH_OUT,
  FLAG_C,
  I64_OUT,
  addWithCarry32,
  addWithCarry64,
  arm64Sdiv,
  arm64Udiv,
  cls32,
  cls64,
  decodeBitmasks,
  evalCond,
  extendReg,
  i64Clz,
  i64Mul,
  logicalFlags,
  rbit32,
  rev16_32,
  rev32_32,
  shift32,
  shift64,
  signExtend32,
  smulh64,
  u64ToAddr,
  umulh64,
} from "./arith.ts";
import { BUS_ADRALN, EmuMemory, MEM_U64, SIGBUS } from "./memory.ts";
import { execSimdFp, execSimdLoadStore } from "./simd.ts";
import { Arm64Cpu, SIGILL, STEP_BRK, STEP_FAULT, STEP_ILL, STEP_OK, STEP_SVC } from "./state.ts";

const WMASK: Uint32Array = new Uint32Array(2);
const TMASK: Uint32Array = new Uint32Array(2);

function setMemFault(cpu: Arm64Cpu, mem: EmuMemory): number {
  const f = mem.lastFault;
  if (f !== null) {
    cpu.faultSignal = f.signal;
    cpu.faultCode = f.code;
    cpu.faultAddr = f.addr;
  } else {
    cpu.faultSignal = 11;
    cpu.faultCode = 1;
    cpu.faultAddr = 0;
  }
  return STEP_FAULT;
}

function setSpAlignFault(cpu: Arm64Cpu, addr: number): number {
  cpu.faultSignal = SIGBUS;
  cpu.faultCode = BUS_ADRALN;
  cpu.faultAddr = addr;
  return STEP_FAULT;
}

function setIllegal(cpu: Arm64Cpu, pc: number): number {
  cpu.faultSignal = SIGILL;
  cpu.faultCode = 1;
  cpu.faultAddr = pc;
  return STEP_ILL;
}

/** Adds signed `delta` to 64-bit `(lo, hi)` and returns safe integer address (or -1). */
function addAddrSigned(lo: number, hi: number, delta: number): number {
  const dLo: number = delta | 0;
  const dHi: number = dLo < 0 ? 0xffffffff : 0;
  addWithCarry64(lo, hi, dLo >>> 0, dHi, 0);
  return u64ToAddr(ARITH_OUT[0] as number, ARITH_OUT[1] as number);
}

/** Executes one 32-bit A64 instruction at `cpu.getPc()`. Advances PC on `STEP_OK` and `STEP_SVC`. */
export function stepCpu(cpu: Arm64Cpu, mem: EmuMemory): number {
  cpu.lastBranchDecision = -1;
  cpu.lastCallTarget = -1;
  cpu.lastInsnWasRet = false;
  const pc: number = cpu.getPc();
  const word: number = mem.fetchInsn(pc);
  if (word < 0) {
    return setMemFault(cpu, mem);
  }
  const nextPc: number = pc + 4;
  const op0: number = (word >>> 25) & 0xf;

  // -------------------------------------------------------------------------
  // 1. Data Processing — Immediate: op0 = 100x
  // -------------------------------------------------------------------------
  if ((op0 & 0xe) === 0x8) {
    const op1: number = (word >>> 23) & 7;

    // PC-rel addressing: ADR (op=0) / ADRP (op=1)
    if (op1 === 0 || op1 === 1) {
      const op: number = (word >>> 31) & 1;
      const immlo: number = (word >>> 29) & 3;
      const immhi: number = (word >>> 5) & 0x7ffff;
      const imm21: number = signExtend32((immhi << 2) | immlo, 21);
      const rd: number = word & 31;
      const base: number = op === 1 ? Math.floor(pc / 4096) * 4096 : pc;
      const target: number = op === 1 ? base + imm21 * 4096 : base + imm21;
      cpu.setRegAddr(rd, target, false);
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Add/Subtract (immediate)
    if (op1 === 2 || op1 === 3) {
      const sf: number = (word >>> 31) & 1;
      const isSub: boolean = ((word >>> 30) & 1) !== 0;
      const setFlags: boolean = ((word >>> 29) & 1) !== 0;
      const sh: number = (word >>> 22) & 1;
      const imm12: number = (word >>> 10) & 0xfff;
      const rn: number = (word >>> 5) & 31;
      const rd: number = word & 31;
      const imm: number = sh !== 0 ? ((imm12 << 12) >>> 0) : imm12;
      const aLo: number = cpu.getRegLo(rn, true);
      const aHi: number = cpu.getRegHi(rn, true);
      if (sf === 1) {
        const bLo: number = isSub ? (~imm) >>> 0 : imm;
        const bHi: number = isSub ? 0xffffffff : 0;
        addWithCarry64(aLo, aHi, bLo, bHi, isSub ? 1 : 0);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, !setFlags);
      } else {
        const bLo: number = isSub ? (~imm) >>> 0 : imm;
        addWithCarry32(aLo, bLo, isSub ? 1 : 0);
        cpu.setReg(rd, ARITH_OUT[0] as number, 0, false, !setFlags);
      }
      if (setFlags) cpu.nzcv = ARITH_OUT[2] as number;
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Logical (immediate)
    if (op1 === 4) {
      const sf: number = (word >>> 31) & 1;
      const opc: number = (word >>> 29) & 3;
      const nBit: number = (word >>> 22) & 1;
      const immr: number = (word >>> 16) & 0x3f;
      const imms: number = (word >>> 10) & 0x3f;
      const rn: number = (word >>> 5) & 31;
      const rd: number = word & 31;
      const is64: boolean = sf === 1;
      if (!decodeBitmasks(nBit, imms, immr, is64, true, WMASK, TMASK)) {
        return setIllegal(cpu, pc);
      }
      const aLo: number = cpu.getRegLo(rn, false);
      const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      const mLo: number = WMASK[0] as number;
      const mHi: number = is64 ? (WMASK[1] as number) : 0;
      let rLo: number;
      let rHi: number;
      if (opc === 0 || opc === 3) {
        rLo = (aLo & mLo) >>> 0;
        rHi = (aHi & mHi) >>> 0;
      } else if (opc === 1) {
        rLo = (aLo | mLo) >>> 0;
        rHi = (aHi | mHi) >>> 0;
      } else {
        rLo = (aLo ^ mLo) >>> 0;
        rHi = (aHi ^ mHi) >>> 0;
      }
      const setFlags: boolean = opc === 3;
      cpu.setReg(rd, rLo, rHi, is64, !setFlags);
      if (setFlags) cpu.nzcv = logicalFlags(rLo, rHi, is64);
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Move wide (immediate): MOVN (0), MOVZ (2), MOVK (3)
    if (op1 === 5) {
      const sf: number = (word >>> 31) & 1;
      const opc: number = (word >>> 29) & 3;
      const hw: number = (word >>> 21) & 3;
      const imm16: number = (word >>> 5) & 0xffff;
      const rd: number = word & 31;
      const is64: boolean = sf === 1;
      if (opc === 1 || (!is64 && hw >= 2)) {
        return setIllegal(cpu, pc);
      }
      let rLo: number = opc === 3 ? cpu.getRegLo(rd, false) : 0;
      let rHi: number = opc === 3 && is64 ? cpu.getRegHi(rd, false) : 0;
      if (hw === 0) {
        rLo = ((rLo & 0xffff0000) | imm16) >>> 0;
      } else if (hw === 1) {
        rLo = ((rLo & 0x0000ffff) | (imm16 << 16)) >>> 0;
      } else if (hw === 2) {
        rHi = ((rHi & 0xffff0000) | imm16) >>> 0;
      } else {
        rHi = ((rHi & 0x0000ffff) | (imm16 << 16)) >>> 0;
      }
      if (opc === 0) {
        rLo = (~rLo) >>> 0;
        rHi = is64 ? (~rHi) >>> 0 : 0;
      }
      cpu.setReg(rd, rLo, rHi, is64, false);
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Bitfield: SBFM (0), BFM (1), UBFM (2)
    if (op1 === 6) {
      const sf: number = (word >>> 31) & 1;
      const opc: number = (word >>> 29) & 3;
      const nBit: number = (word >>> 22) & 1;
      const immr: number = (word >>> 16) & 0x3f;
      const imms: number = (word >>> 10) & 0x3f;
      const rn: number = (word >>> 5) & 31;
      const rd: number = word & 31;
      const is64: boolean = sf === 1;
      if (opc === 3 || nBit !== sf || (!is64 && (immr >= 32 || imms >= 32))) {
        return setIllegal(cpu, pc);
      }
      if (!decodeBitmasks(nBit, imms, immr, is64, false, WMASK, TMASK)) {
        return setIllegal(cpu, pc);
      }
      const sLo: number = cpu.getRegLo(rn, false);
      const sHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      const dLo: number = opc === 1 ? cpu.getRegLo(rd, false) : 0;
      const dHi: number = opc === 1 && is64 ? cpu.getRegHi(rd, false) : 0;
      let rotLo: number;
      let rotHi: number;
      if (is64) {
        shift64(sLo, sHi, 3, immr);
        rotLo = ARITH_OUT[0] as number;
        rotHi = ARITH_OUT[1] as number;
      } else {
        rotLo = shift32(sLo, 3, immr);
        rotHi = 0;
      }
      const wLo: number = WMASK[0] as number;
      const wHi: number = is64 ? (WMASK[1] as number) : 0;
      const tLo: number = TMASK[0] as number;
      const tHi: number = is64 ? (TMASK[1] as number) : 0;
      const botLo: number = ((rotLo & wLo) | (dLo & ~wLo)) >>> 0;
      const botHi: number = ((rotHi & wHi) | (dHi & ~wHi)) >>> 0;
      let topLo: number = 0;
      let topHi: number = 0;
      if (opc === 0) {
        const signBit: number = imms < 32 ? ((sLo >>> imms) & 1) : ((sHi >>> (imms - 32)) & 1);
        if (signBit !== 0) {
          topLo = 0xffffffff;
          topHi = is64 ? 0xffffffff : 0;
        }
      } else if (opc === 1) {
        topLo = dLo;
        topHi = dHi;
      }
      const rLo: number = ((topLo & ~tLo) | (botLo & tLo)) >>> 0;
      const rHi: number = is64 ? (((topHi & ~tHi) | (botHi & tHi)) >>> 0) : 0;
      cpu.setReg(rd, rLo, rHi, is64, false);
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Extract: EXTR
    if (op1 === 7) {
      const sf: number = (word >>> 31) & 1;
      const op21: number = (word >>> 29) & 3;
      const nBit: number = (word >>> 22) & 1;
      const o0: number = (word >>> 21) & 1;
      const rm: number = (word >>> 16) & 31;
      const imms: number = (word >>> 10) & 0x3f;
      const rn: number = (word >>> 5) & 31;
      const rd: number = word & 31;
      const is64: boolean = sf === 1;
      if (op21 !== 0 || nBit !== sf || o0 !== 0 || (!is64 && imms >= 32)) {
        return setIllegal(cpu, pc);
      }
      const nLo: number = cpu.getRegLo(rn, false);
      const nHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      const mLo: number = cpu.getRegLo(rm, false);
      const mHi: number = is64 ? cpu.getRegHi(rm, false) : 0;
      if (!is64) {
        const res: number = imms === 0 ? mLo : (((mLo >>> imms) | (nLo << (32 - imms))) >>> 0);
        cpu.setReg(rd, res, 0, false, false);
      } else {
        let rLo: number;
        let rHi: number;
        if (imms === 0) {
          rLo = mLo;
          rHi = mHi;
        } else if (imms < 32) {
          rLo = ((mLo >>> imms) | (mHi << (32 - imms))) >>> 0;
          rHi = ((mHi >>> imms) | (nLo << (32 - imms))) >>> 0;
        } else if (imms === 32) {
          rLo = mHi;
          rHi = nLo;
        } else {
          const k: number = imms - 32;
          rLo = ((mHi >>> k) | (nLo << (32 - k))) >>> 0;
          rHi = ((nLo >>> k) | (nHi << (32 - k))) >>> 0;
        }
        cpu.setReg(rd, rLo, rHi, true, false);
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    return setIllegal(cpu, pc);
  }

  // -------------------------------------------------------------------------
  // 2. Branches, Exception Generating, and System: op0 = 101x
  // -------------------------------------------------------------------------
  if ((op0 & 0xe) === 0xa) {
    // Conditional branch: B.<cond>
    if (((word & 0xff000010) >>> 0) === 0x54000000) {
      const cond: number = word & 0xf;
      const imm19: number = signExtend32((word >>> 5) & 0x7ffff, 19);
      const taken: boolean = evalCond(cond, cpu.nzcv);
      cpu.lastBranchDecision = taken ? 1 : 0;
      if (taken) {
        cpu.setPc(pc + imm19 * 4);
      } else {
        cpu.setPc(nextPc);
      }
      return STEP_OK;
    }

    // Exception generation: SVC / BRK / HLT
    if (((word & 0xff000000) >>> 0) === 0xd4000000) {
      const opc: number = (word >>> 21) & 7;
      const imm16: number = (word >>> 5) & 0xffff;
      const op2: number = (word >>> 2) & 7;
      const ll: number = word & 3;
      if (op2 === 0 && opc === 0 && ll === 1) {
        cpu.lastImm = imm16;
        cpu.setPc(nextPc);
        return STEP_SVC;
      }
      if (op2 === 0 && (opc === 1 || opc === 2) && ll === 0) {
        cpu.lastImm = imm16;
        return STEP_BRK;
      }
      return setIllegal(cpu, pc);
    }

    // System / Hints / Barriers / MRS / MSR
    if (((word & 0xffc00000) >>> 0) === 0xd5000000) {
      // Hints (NOP, YIELD, WFE, WFI, SEV, SEVL, BTI, CSDB, PAC hints)
      if (((word & 0xfffff01f) >>> 0) === 0xd503201f) {
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      // Barriers (CLREX, DSB, DMB, ISB)
      if (((word & 0xfffff01f) >>> 0) === 0xd503301f) {
        if (((word >>> 5) & 7) === 2) cpu.exclusiveValid = false; // CLREX
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      // MSR NZCV, Xt
      if (((word & 0xffffffe0) >>> 0) === 0xd51b4200) {
        cpu.nzcv = (cpu.getRegLo(word & 31, false) & 0xf0000000) >>> 0;
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      // MRS Xt, NZCV
      if (((word & 0xffffffe0) >>> 0) === 0xd53b4200) {
        cpu.setReg(word & 31, cpu.nzcv, 0, true, false);
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      // MRS Xt, TPIDR_EL0
      if (((word & 0xffffffe0) >>> 0) === 0xd53bd040) {
        cpu.setReg(word & 31, cpu.tpidrLo, cpu.tpidrHi, true, false);
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      // MSR TPIDR_EL0, Xt
      if (((word & 0xffffffe0) >>> 0) === 0xd51bd040) {
        const rt: number = word & 31;
        cpu.tpidrLo = cpu.getRegLo(rt, false);
        cpu.tpidrHi = cpu.getRegHi(rt, false);
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      // MRS Xt, CNTFRQ_EL0 / CNTVCT_EL0 / DCZID_EL0 / CTR_EL0
      if (((word & 0xfff00000) >>> 0) === 0xd5300000) {
        const sysreg: number = (word >>> 5) & 0x7fff;
        const rt: number = word & 31;
        if (sysreg === 0x5f00) { // CNTFRQ_EL0
          cpu.setReg(rt, 24000000, 0, true, false);
          cpu.setPc(nextPc);
          return STEP_OK;
        }
        if (sysreg === 0x5f02 || sysreg === 0x5807 || sysreg === 0x5801) { // CNTVCT_EL0, DCZID_EL0, CTR_EL0
          cpu.setReg(rt, sysreg === 0x5807 ? 0x10 : 0, 0, true, false);
          cpu.setPc(nextPc);
          return STEP_OK;
        }
      }
      return setIllegal(cpu, pc);
    }

    // Unconditional branch (register): BR / BLR / RET / RETAA / RETAB
    if (((word & 0xfe000000) >>> 0) === 0xd6000000) {
      if (word === 0xd65f0bff || word === 0xd65f0fff) {
        cpu.lastInsnWasRet = true;
        cpu.setPc(cpu.getRegAddr(30, false));
        return STEP_OK;
      }
      const opc: number = (word >>> 21) & 0xf;
      const op2: number = (word >>> 16) & 0x1f;
      const op3: number = (word >>> 10) & 0x3f;
      const rn: number = (word >>> 5) & 31;
      const op4: number = word & 0x1f;
      if (op2 === 0x1f && op3 === 0 && op4 === 0 && opc <= 2) {
        const target: number = cpu.getRegAddr(rn, false);
        if (opc === 1) {
          cpu.setRegAddr(30, nextPc, false);
          cpu.lastCallTarget = target;
        } else if (opc === 2) {
          cpu.lastInsnWasRet = true;
        }
        cpu.setPc(target);
        return STEP_OK;
      }
      return setIllegal(cpu, pc);
    }

    // Unconditional branch (immediate): B / BL
    if ((word & 0x7c000000) === 0x14000000) {
      const isLink: boolean = (word >>> 31) !== 0;
      const imm26: number = signExtend32(word & 0x3ffffff, 26);
      const target: number = pc + imm26 * 4;
      if (isLink) {
        cpu.setRegAddr(30, nextPc, false);
        cpu.lastCallTarget = target;
      }
      cpu.setPc(target);
      return STEP_OK;
    }

    // Compare and branch: CBZ / CBNZ
    if ((word & 0x7e000000) === 0x34000000) {
      const sf: number = (word >>> 31) & 1;
      const isNz: boolean = ((word >>> 24) & 1) !== 0;
      const imm19: number = signExtend32((word >>> 5) & 0x7ffff, 19);
      const rt: number = word & 31;
      const lo: number = cpu.getRegLo(rt, false);
      const hi: number = sf === 1 ? cpu.getRegHi(rt, false) : 0;
      const isZero: boolean = lo === 0 && hi === 0;
      const taken: boolean = isNz ? !isZero : isZero;
      cpu.lastBranchDecision = taken ? 1 : 0;
      if (taken) {
        cpu.setPc(pc + imm19 * 4);
      } else {
        cpu.setPc(nextPc);
      }
      return STEP_OK;
    }

    // Test and branch: TBZ / TBNZ
    if ((word & 0x7e000000) === 0x36000000) {
      const b5: number = (word >>> 31) & 1;
      const isNz: boolean = ((word >>> 24) & 1) !== 0;
      const b40: number = (word >>> 19) & 0x1f;
      const bit: number = (b5 << 5) | b40;
      const imm14: number = signExtend32((word >>> 5) & 0x3fff, 14);
      const rt: number = word & 31;
      const tested: number =
        bit < 32
          ? ((cpu.getRegLo(rt, false) >>> bit) & 1)
          : ((cpu.getRegHi(rt, false) >>> (bit - 32)) & 1);
      const taken: boolean = isNz ? tested !== 0 : tested === 0;
      cpu.lastBranchDecision = taken ? 1 : 0;
      if (taken) {
        cpu.setPc(pc + imm14 * 4);
      } else {
        cpu.setPc(nextPc);
      }
      return STEP_OK;
    }

    return setIllegal(cpu, pc);
  }

  // -------------------------------------------------------------------------
  // 3. Loads and Stores: op0 = x1x0
  // -------------------------------------------------------------------------
  if ((op0 & 0x5) === 0x4) {
    // Advanced SIMD ld1/st1/ld1r
    if (((word & 0xbe000000) >>> 0) === 0x0c000000) {
      const st: number = execSimdLoadStore(word, cpu, mem);
      if (st === STEP_OK) cpu.setPc(nextPc);
      return st;
    }

    // Load/Store Exclusive & Load-Acquire / Store-Release
    if ((word & 0x3f000000) === 0x08000000) {
      const size: number = (word >>> 30) & 3;
      const o2: number = (word >>> 23) & 1;
      const isLoad: boolean = ((word >>> 22) & 1) !== 0;
      const o1: number = (word >>> 21) & 1;
      const rs: number = (word >>> 16) & 31;
      const rn: number = (word >>> 5) & 31;
      const rt: number = word & 31;
      if (o1 !== 0) return setIllegal(cpu, pc);
      const addr: number = cpu.getRegAddr(rn, true);
      if (rn === 31 && (addr & 15) !== 0) return setSpAlignFault(cpu, addr);
      if (isLoad) {
        if (o2 === 0) cpu.exclusiveValid = true;
        if (size === 0) {
          const b: number = mem.readU8(addr);
          if (b < 0) return setMemFault(cpu, mem);
          cpu.setReg(rt, b, 0, false, false);
        } else if (size === 1) {
          const h: number = mem.readU16(addr);
          if (h < 0) return setMemFault(cpu, mem);
          cpu.setReg(rt, h, 0, false, false);
        } else if (size === 2) {
          const w: number = mem.readU32(addr);
          if (w < 0) return setMemFault(cpu, mem);
          cpu.setReg(rt, w, 0, false, false);
        } else {
          if (!mem.readU64(addr)) return setMemFault(cpu, mem);
          cpu.setReg(rt, MEM_U64[0] as number, MEM_U64[1] as number, true, false);
        }
      } else {
        const isExcl: boolean = o2 === 0;
        if (isExcl && !cpu.exclusiveValid) {
          cpu.setReg(rs, 1, 0, false, false);
          cpu.setPc(nextPc);
          return STEP_OK;
        }
        const lo: number = cpu.getRegLo(rt, false);
        const hi: number = cpu.getRegHi(rt, false);
        let ok: boolean;
        if (size === 0) ok = mem.writeU8(addr, lo);
        else if (size === 1) ok = mem.writeU16(addr, lo);
        else if (size === 2) ok = mem.writeU32(addr, lo);
        else ok = mem.writeU64(addr, lo, hi);
        if (!ok) return setMemFault(cpu, mem);
        if (isExcl) {
          cpu.exclusiveValid = false;
          cpu.setReg(rs, 0, 0, false, false);
        }
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // PC-relative literal load
    if ((word & 0x3b000000) === 0x18000000) {
      const opc: number = (word >>> 30) & 3;
      const isVec: boolean = ((word >>> 26) & 1) !== 0;
      const imm19: number = signExtend32((word >>> 5) & 0x7ffff, 19);
      const rt: number = word & 31;
      const addr: number = pc + imm19 * 4;
      if (!isVec) {
        if (opc === 0) {
          const w: number = mem.readU32(addr);
          if (w < 0) return setMemFault(cpu, mem);
          cpu.setReg(rt, w, 0, false, false);
        } else if (opc === 1) {
          if (!mem.readU64(addr)) return setMemFault(cpu, mem);
          cpu.setReg(rt, MEM_U64[0] as number, MEM_U64[1] as number, true, false);
        } else if (opc === 2) {
          const w: number = mem.readU32(addr);
          if (w < 0) return setMemFault(cpu, mem);
          const s: number = w | 0;
          cpu.setReg(rt, s >>> 0, s < 0 ? 0xffffffff : 0, true, false);
        } else {
          // PRFM literal: no-op
        }
      } else {
        const base: number = rt * 4;
        if (opc === 0) {
          const w: number = mem.readU32(addr);
          if (w < 0) return setMemFault(cpu, mem);
          cpu.v[base] = w; cpu.v[base + 1] = 0; cpu.v[base + 2] = 0; cpu.v[base + 3] = 0;
        } else if (opc === 1) {
          if (!mem.readU64(addr)) return setMemFault(cpu, mem);
          cpu.v[base] = MEM_U64[0] as number; cpu.v[base + 1] = MEM_U64[1] as number;
          cpu.v[base + 2] = 0; cpu.v[base + 3] = 0;
        } else if (opc === 2) {
          if (!mem.readU64(addr)) return setMemFault(cpu, mem);
          const l0: number = MEM_U64[0] as number;
          const l1: number = MEM_U64[1] as number;
          if (!mem.readU64(addr + 8)) return setMemFault(cpu, mem);
          cpu.v[base] = l0; cpu.v[base + 1] = l1;
          cpu.v[base + 2] = MEM_U64[0] as number; cpu.v[base + 3] = MEM_U64[1] as number;
        } else {
          return setIllegal(cpu, pc);
        }
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Load/Store Pair (LDP / STP / LDPSW / LDNP / STNP)
    if ((word & 0x3a000000) === 0x28000000) {
      const opc: number = (word >>> 30) & 3;
      const isVec: boolean = ((word >>> 26) & 1) !== 0;
      const mode: number = (word >>> 23) & 3; // 0=no-alloc, 1=post, 2=offset, 3=pre
      const isLoad: boolean = ((word >>> 22) & 1) !== 0;
      const imm7: number = signExtend32((word >>> 15) & 0x7f, 7);
      const rt2: number = (word >>> 10) & 31;
      const rn: number = (word >>> 5) & 31;
      const rt: number = word & 31;
      if (!isVec && opc === 3) return setIllegal(cpu, pc);
      if (isVec && opc === 3) return setIllegal(cpu, pc);
      const scale: number = isVec ? (4 << opc) : (opc === 2 ? 8 : 4);
      const offset: number = imm7 * scale;
      const baseLo: number = cpu.getRegLo(rn, true);
      const baseHi: number = cpu.getRegHi(rn, true);
      const baseAddr: number = u64ToAddr(baseLo, baseHi);
      if (rn === 31 && (baseAddr & 15) !== 0) return setSpAlignFault(cpu, baseAddr);
      const addr: number = mode === 1 ? baseAddr : addAddrSigned(baseLo, baseHi, offset);

      if (!isVec) {
        if (isLoad) {
          if (opc === 0) {
            const w1: number = mem.readU32(addr);
            if (w1 < 0) return setMemFault(cpu, mem);
            const w2: number = mem.readU32(addr + 4);
            if (w2 < 0) return setMemFault(cpu, mem);
            cpu.setReg(rt, w1, 0, false, false);
            cpu.setReg(rt2, w2, 0, false, false);
          } else if (opc === 1) {
            // LDPSW
            const w1: number = mem.readU32(addr);
            if (w1 < 0) return setMemFault(cpu, mem);
            const w2: number = mem.readU32(addr + 4);
            if (w2 < 0) return setMemFault(cpu, mem);
            const s1: number = w1 | 0;
            const s2: number = w2 | 0;
            cpu.setReg(rt, s1 >>> 0, s1 < 0 ? 0xffffffff : 0, true, false);
            cpu.setReg(rt2, s2 >>> 0, s2 < 0 ? 0xffffffff : 0, true, false);
          } else {
            if (!mem.readU64(addr)) return setMemFault(cpu, mem);
            const l1: number = MEM_U64[0] as number;
            const h1: number = MEM_U64[1] as number;
            if (!mem.readU64(addr + 8)) return setMemFault(cpu, mem);
            const l2: number = MEM_U64[0] as number;
            const h2: number = MEM_U64[1] as number;
            cpu.setReg(rt, l1, h1, true, false);
            cpu.setReg(rt2, l2, h2, true, false);
          }
        } else {
          if (opc === 0) {
            if (!mem.writeU32(addr, cpu.getRegLo(rt, false))) return setMemFault(cpu, mem);
            if (!mem.writeU32(addr + 4, cpu.getRegLo(rt2, false))) return setMemFault(cpu, mem);
          } else if (opc === 2) {
            if (!mem.writeU64(addr, cpu.getRegLo(rt, false), cpu.getRegHi(rt, false))) return setMemFault(cpu, mem);
            if (!mem.writeU64(addr + 8, cpu.getRegLo(rt2, false), cpu.getRegHi(rt2, false))) return setMemFault(cpu, mem);
          } else {
            return setIllegal(cpu, pc);
          }
        }
      } else {
        const b1: number = rt * 4;
        const b2: number = rt2 * 4;
        if (isLoad) {
          if (opc === 0) {
            const w1: number = mem.readU32(addr);
            if (w1 < 0) return setMemFault(cpu, mem);
            const w2: number = mem.readU32(addr + 4);
            if (w2 < 0) return setMemFault(cpu, mem);
            cpu.v[b1] = w1; cpu.v[b1 + 1] = 0; cpu.v[b1 + 2] = 0; cpu.v[b1 + 3] = 0;
            cpu.v[b2] = w2; cpu.v[b2 + 1] = 0; cpu.v[b2 + 2] = 0; cpu.v[b2 + 3] = 0;
          } else if (opc === 1) {
            if (!mem.readU64(addr)) return setMemFault(cpu, mem);
            const l1: number = MEM_U64[0] as number; const h1: number = MEM_U64[1] as number;
            if (!mem.readU64(addr + 8)) return setMemFault(cpu, mem);
            cpu.v[b1] = l1; cpu.v[b1 + 1] = h1; cpu.v[b1 + 2] = 0; cpu.v[b1 + 3] = 0;
            cpu.v[b2] = MEM_U64[0] as number; cpu.v[b2 + 1] = MEM_U64[1] as number; cpu.v[b2 + 2] = 0; cpu.v[b2 + 3] = 0;
          } else {
            if (!mem.readU64(addr)) return setMemFault(cpu, mem);
            const q0: number = MEM_U64[0] as number; const q1: number = MEM_U64[1] as number;
            if (!mem.readU64(addr + 8)) return setMemFault(cpu, mem);
            const q2: number = MEM_U64[0] as number; const q3: number = MEM_U64[1] as number;
            if (!mem.readU64(addr + 16)) return setMemFault(cpu, mem);
            const r0: number = MEM_U64[0] as number; const r1: number = MEM_U64[1] as number;
            if (!mem.readU64(addr + 24)) return setMemFault(cpu, mem);
            cpu.v[b1] = q0; cpu.v[b1 + 1] = q1; cpu.v[b1 + 2] = q2; cpu.v[b1 + 3] = q3;
            cpu.v[b2] = r0; cpu.v[b2 + 1] = r1; cpu.v[b2 + 2] = MEM_U64[0] as number; cpu.v[b2 + 3] = MEM_U64[1] as number;
          }
        } else {
          if (opc === 0) {
            if (!mem.writeU32(addr, cpu.v[b1] as number)) return setMemFault(cpu, mem);
            if (!mem.writeU32(addr + 4, cpu.v[b2] as number)) return setMemFault(cpu, mem);
          } else if (opc === 1) {
            if (!mem.writeU64(addr, cpu.v[b1] as number, cpu.v[b1 + 1] as number)) return setMemFault(cpu, mem);
            if (!mem.writeU64(addr + 8, cpu.v[b2] as number, cpu.v[b2 + 1] as number)) return setMemFault(cpu, mem);
          } else {
            if (!mem.writeU64(addr, cpu.v[b1] as number, cpu.v[b1 + 1] as number)) return setMemFault(cpu, mem);
            if (!mem.writeU64(addr + 8, cpu.v[b1 + 2] as number, cpu.v[b1 + 3] as number)) return setMemFault(cpu, mem);
            if (!mem.writeU64(addr + 16, cpu.v[b2] as number, cpu.v[b2 + 1] as number)) return setMemFault(cpu, mem);
            if (!mem.writeU64(addr + 24, cpu.v[b2 + 2] as number, cpu.v[b2 + 3] as number)) return setMemFault(cpu, mem);
          }
        }
      }
      if (mode === 1 || mode === 3) {
        cpu.setRegAddr(rn, addAddrSigned(baseLo, baseHi, offset), true);
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Load/Store Register (unsigned offset, unscaled, post/pre-index, register offset)
    if ((word & 0x3a000000) === 0x38000000) {
      const size: number = (word >>> 30) & 3;
      const isVec: boolean = ((word >>> 26) & 1) !== 0;
      const isUnsignedImm: boolean = ((word >>> 24) & 1) !== 0;
      const opc: number = (word >>> 22) & 3;
      const rn: number = (word >>> 5) & 31;
      const rt: number = word & 31;

      // PRFM / PRFUM: no-op
      if (!isVec && size === 3 && opc === 2) {
        cpu.setPc(nextPc);
        return STEP_OK;
      }

      const scaleLog: number = isVec && opc >= 2 ? 4 : size;
      if (isVec && opc >= 2 && size !== 0) return setIllegal(cpu, pc);
      const accessBytes: number = 1 << scaleLog;

      const baseLo: number = cpu.getRegLo(rn, true);
      const baseHi: number = cpu.getRegHi(rn, true);
      const baseAddr: number = u64ToAddr(baseLo, baseHi);
      if (rn === 31 && (baseAddr & 15) !== 0) return setSpAlignFault(cpu, baseAddr);

      let addr: number;
      let writeback: boolean = false;
      let wbAddr: number = baseAddr;

      if (isUnsignedImm) {
        const imm12: number = (word >>> 10) & 0xfff;
        addr = addAddrSigned(baseLo, baseHi, imm12 * accessBytes);
      } else if (((word >>> 21) & 1) === 1 && (word & 0x0c00) === 0x0800) {
        // Register offset
        const rm: number = (word >>> 16) & 31;
        const option: number = (word >>> 13) & 7;
        const shiftFlag: number = (word >>> 12) & 1;
        extendReg(cpu.getRegLo(rm, false), cpu.getRegHi(rm, false), option, shiftFlag !== 0 ? scaleLog : 0, true);
        addWithCarry64(baseLo, baseHi, ARITH_OUT[0] as number, ARITH_OUT[1] as number, 0);
        addr = u64ToAddr(ARITH_OUT[0] as number, ARITH_OUT[1] as number);
      } else if (((word >>> 21) & 1) === 0) {
        const imm9: number = signExtend32((word >>> 12) & 0x1ff, 9);
        const mode: number = (word >>> 10) & 3;
        if (mode === 0) {
          // Unscaled (LDUR/STUR)
          addr = addAddrSigned(baseLo, baseHi, imm9);
        } else if (mode === 1) {
          // Post-index
          addr = baseAddr;
          wbAddr = addAddrSigned(baseLo, baseHi, imm9);
          writeback = true;
        } else if (mode === 3) {
          // Pre-index
          wbAddr = addAddrSigned(baseLo, baseHi, imm9);
          addr = wbAddr;
          writeback = true;
        } else {
          return setIllegal(cpu, pc);
        }
      } else {
        return setIllegal(cpu, pc);
      }

      if (!isVec) {
        if (opc === 0) {
          // Store
          const lo: number = cpu.getRegLo(rt, false);
          const hi: number = cpu.getRegHi(rt, false);
          let ok: boolean;
          if (size === 0) ok = mem.writeU8(addr, lo);
          else if (size === 1) ok = mem.writeU16(addr, lo);
          else if (size === 2) ok = mem.writeU32(addr, lo);
          else ok = mem.writeU64(addr, lo, hi);
          if (!ok) return setMemFault(cpu, mem);
        } else {
          // Load (opc=1 unsigned, opc=2 sign-extend to 64, opc=3 sign-extend to 32)
          if (size === 0) {
            const b: number = mem.readU8(addr);
            if (b < 0) return setMemFault(cpu, mem);
            if (opc === 1) cpu.setReg(rt, b, 0, false, false);
            else {
              const s: number = (b << 24) >> 24;
              cpu.setReg(rt, s >>> 0, s < 0 ? 0xffffffff : 0, opc === 2, false);
            }
          } else if (size === 1) {
            const h: number = mem.readU16(addr);
            if (h < 0) return setMemFault(cpu, mem);
            if (opc === 1) cpu.setReg(rt, h, 0, false, false);
            else {
              const s: number = (h << 16) >> 16;
              cpu.setReg(rt, s >>> 0, s < 0 ? 0xffffffff : 0, opc === 2, false);
            }
          } else if (size === 2) {
            const w: number = mem.readU32(addr);
            if (w < 0) return setMemFault(cpu, mem);
            if (opc === 1) cpu.setReg(rt, w, 0, false, false);
            else if (opc === 2) {
              const s: number = w | 0;
              cpu.setReg(rt, s >>> 0, s < 0 ? 0xffffffff : 0, true, false);
            } else {
              return setIllegal(cpu, pc);
            }
          } else {
            if (opc !== 1) return setIllegal(cpu, pc);
            if (!mem.readU64(addr)) return setMemFault(cpu, mem);
            cpu.setReg(rt, MEM_U64[0] as number, MEM_U64[1] as number, true, false);
          }
        }
      } else {
        const isLoad: boolean = (opc & 1) !== 0;
        const vBase: number = rt * 4;
        if (isLoad) {
          if (accessBytes === 1) {
            const b: number = mem.readU8(addr);
            if (b < 0) return setMemFault(cpu, mem);
            cpu.v[vBase] = b; cpu.v[vBase + 1] = 0; cpu.v[vBase + 2] = 0; cpu.v[vBase + 3] = 0;
          } else if (accessBytes === 2) {
            const h: number = mem.readU16(addr);
            if (h < 0) return setMemFault(cpu, mem);
            cpu.v[vBase] = h; cpu.v[vBase + 1] = 0; cpu.v[vBase + 2] = 0; cpu.v[vBase + 3] = 0;
          } else if (accessBytes === 4) {
            const w: number = mem.readU32(addr);
            if (w < 0) return setMemFault(cpu, mem);
            cpu.v[vBase] = w; cpu.v[vBase + 1] = 0; cpu.v[vBase + 2] = 0; cpu.v[vBase + 3] = 0;
          } else if (accessBytes === 8) {
            if (!mem.readU64(addr)) return setMemFault(cpu, mem);
            cpu.v[vBase] = MEM_U64[0] as number; cpu.v[vBase + 1] = MEM_U64[1] as number;
            cpu.v[vBase + 2] = 0; cpu.v[vBase + 3] = 0;
          } else {
            if (!mem.readU64(addr)) return setMemFault(cpu, mem);
            const l0: number = MEM_U64[0] as number; const l1: number = MEM_U64[1] as number;
            if (!mem.readU64(addr + 8)) return setMemFault(cpu, mem);
            cpu.v[vBase] = l0; cpu.v[vBase + 1] = l1;
            cpu.v[vBase + 2] = MEM_U64[0] as number; cpu.v[vBase + 3] = MEM_U64[1] as number;
          }
        } else {
          let ok: boolean;
          if (accessBytes === 1) ok = mem.writeU8(addr, cpu.v[vBase] as number);
          else if (accessBytes === 2) ok = mem.writeU16(addr, cpu.v[vBase] as number);
          else if (accessBytes === 4) ok = mem.writeU32(addr, cpu.v[vBase] as number);
          else if (accessBytes === 8) ok = mem.writeU64(addr, cpu.v[vBase] as number, cpu.v[vBase + 1] as number);
          else {
            ok =
              mem.writeU64(addr, cpu.v[vBase] as number, cpu.v[vBase + 1] as number) &&
              mem.writeU64(addr + 8, cpu.v[vBase + 2] as number, cpu.v[vBase + 3] as number);
          }
          if (!ok) return setMemFault(cpu, mem);
        }
      }

      if (writeback) {
        cpu.setRegAddr(rn, wbAddr, true);
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    return setIllegal(cpu, pc);
  }

  // -------------------------------------------------------------------------
  // 4. Data Processing — Register: op0 = x101
  // -------------------------------------------------------------------------
  if ((op0 & 0x7) === 0x5) {
    const sf: number = (word >>> 31) & 1;
    const is64: boolean = sf === 1;
    const rm: number = (word >>> 16) & 31;
    const rn: number = (word >>> 5) & 31;
    const rd: number = word & 31;

    // Logical (shifted register): [28:24] = 01010
    if ((word & 0x1f000000) === 0x0a000000) {
      const opc: number = (word >>> 29) & 3;
      const shiftType: number = (word >>> 22) & 3;
      const invert: boolean = ((word >>> 21) & 1) !== 0;
      const imm6: number = (word >>> 10) & 0x3f;
      if (!is64 && imm6 >= 32) return setIllegal(cpu, pc);
      const aLo: number = cpu.getRegLo(rn, false);
      const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      let bLo: number;
      let bHi: number;
      if (is64) {
        shift64(cpu.getRegLo(rm, false), cpu.getRegHi(rm, false), shiftType, imm6);
        bLo = ARITH_OUT[0] as number;
        bHi = ARITH_OUT[1] as number;
      } else {
        bLo = shift32(cpu.getRegLo(rm, false), shiftType, imm6);
        bHi = 0;
      }
      if (invert) {
        bLo = (~bLo) >>> 0;
        bHi = is64 ? (~bHi) >>> 0 : 0;
      }
      let rLo: number;
      let rHi: number;
      if (opc === 0 || opc === 3) {
        rLo = (aLo & bLo) >>> 0;
        rHi = (aHi & bHi) >>> 0;
      } else if (opc === 1) {
        rLo = (aLo | bLo) >>> 0;
        rHi = (aHi | bHi) >>> 0;
      } else {
        rLo = (aLo ^ bLo) >>> 0;
        rHi = (aHi ^ bHi) >>> 0;
      }
      cpu.setReg(rd, rLo, rHi, is64, false);
      if (opc === 3) cpu.nzcv = logicalFlags(rLo, rHi, is64);
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Add/Subtract (shifted register): [28:24]=01011, [21]=0
    if ((word & 0x1f200000) === 0x0b000000) {
      const isSub: boolean = ((word >>> 30) & 1) !== 0;
      const setFlags: boolean = ((word >>> 29) & 1) !== 0;
      const shiftType: number = (word >>> 22) & 3;
      const imm6: number = (word >>> 10) & 0x3f;
      if (shiftType === 3 || (!is64 && imm6 >= 32)) return setIllegal(cpu, pc);
      const aLo: number = cpu.getRegLo(rn, false);
      const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      let bLo: number;
      let bHi: number;
      if (is64) {
        shift64(cpu.getRegLo(rm, false), cpu.getRegHi(rm, false), shiftType, imm6);
        bLo = ARITH_OUT[0] as number;
        bHi = ARITH_OUT[1] as number;
        if (isSub) { bLo = (~bLo) >>> 0; bHi = (~bHi) >>> 0; }
        addWithCarry64(aLo, aHi, bLo, bHi, isSub ? 1 : 0);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
      } else {
        bLo = shift32(cpu.getRegLo(rm, false), shiftType, imm6);
        if (isSub) bLo = (~bLo) >>> 0;
        addWithCarry32(aLo, bLo, isSub ? 1 : 0);
        cpu.setReg(rd, ARITH_OUT[0] as number, 0, false, false);
      }
      if (setFlags) cpu.nzcv = ARITH_OUT[2] as number;
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Add/Subtract (extended register): [28:24]=01011, [21]=1
    if ((word & 0x1f200000) === 0x0b200000) {
      const isSub: boolean = ((word >>> 30) & 1) !== 0;
      const setFlags: boolean = ((word >>> 29) & 1) !== 0;
      const option: number = (word >>> 13) & 7;
      const imm3: number = (word >>> 10) & 7;
      if (imm3 > 4 || ((word >>> 22) & 3) !== 0) return setIllegal(cpu, pc);
      const aLo: number = cpu.getRegLo(rn, true);
      const aHi: number = is64 ? cpu.getRegHi(rn, true) : 0;
      extendReg(cpu.getRegLo(rm, false), cpu.getRegHi(rm, false), option, imm3, is64);
      let bLo: number = ARITH_OUT[0] as number;
      let bHi: number = ARITH_OUT[1] as number;
      if (is64) {
        if (isSub) { bLo = (~bLo) >>> 0; bHi = (~bHi) >>> 0; }
        addWithCarry64(aLo, aHi, bLo, bHi, isSub ? 1 : 0);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, !setFlags);
      } else {
        if (isSub) bLo = (~bLo) >>> 0;
        addWithCarry32(aLo, bLo, isSub ? 1 : 0);
        cpu.setReg(rd, ARITH_OUT[0] as number, 0, false, !setFlags);
      }
      if (setFlags) cpu.nzcv = ARITH_OUT[2] as number;
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Add/Subtract (with carry): ADC / ADCS / SBC / SBCS
    if ((word & 0x1fe0fc00) === 0x1a000000) {
      const isSub: boolean = ((word >>> 30) & 1) !== 0;
      const setFlags: boolean = ((word >>> 29) & 1) !== 0;
      const cin: number = (cpu.nzcv & FLAG_C) !== 0 ? 1 : 0;
      const aLo: number = cpu.getRegLo(rn, false);
      const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      let bLo: number = cpu.getRegLo(rm, false);
      let bHi: number = is64 ? cpu.getRegHi(rm, false) : 0;
      if (is64) {
        if (isSub) { bLo = (~bLo) >>> 0; bHi = (~bHi) >>> 0; }
        addWithCarry64(aLo, aHi, bLo, bHi, cin);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
      } else {
        if (isSub) bLo = (~bLo) >>> 0;
        addWithCarry32(aLo, bLo, cin);
        cpu.setReg(rd, ARITH_OUT[0] as number, 0, false, false);
      }
      if (setFlags) cpu.nzcv = ARITH_OUT[2] as number;
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Conditional compare (register & immediate): CCMN / CCMP
    if ((word & 0x3fe00410) === 0x3a400000) {
      const isSub: boolean = ((word >>> 30) & 1) !== 0;
      const isImm: boolean = ((word >>> 11) & 1) !== 0;
      const cond: number = (word >>> 12) & 0xf;
      const nzcvImm: number = (word & 0xf) << 28;
      if (evalCond(cond, cpu.nzcv)) {
        const aLo: number = cpu.getRegLo(rn, false);
        const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
        let bLo: number = isImm ? rm : cpu.getRegLo(rm, false);
        let bHi: number = isImm ? 0 : (is64 ? cpu.getRegHi(rm, false) : 0);
        if (is64) {
          if (isSub) { bLo = (~bLo) >>> 0; bHi = (~bHi) >>> 0; }
          addWithCarry64(aLo, aHi, bLo, bHi, isSub ? 1 : 0);
        } else {
          if (isSub) bLo = (~bLo) >>> 0;
          addWithCarry32(aLo, bLo, isSub ? 1 : 0);
        }
        cpu.nzcv = ARITH_OUT[2] as number;
      } else {
        cpu.nzcv = nzcvImm >>> 0;
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Conditional select: CSEL / CSINC / CSINV / CSNEG
    if ((word & 0x1fe00800) === 0x1a800000) {
      const op: number = (word >>> 30) & 1;
      const s: number = (word >>> 29) & 1;
      const cond: number = (word >>> 12) & 0xf;
      const o2: number = (word >>> 10) & 1;
      if (s !== 0) return setIllegal(cpu, pc);
      if (evalCond(cond, cpu.nzcv)) {
        cpu.setReg(rd, cpu.getRegLo(rn, false), is64 ? cpu.getRegHi(rn, false) : 0, is64, false);
      } else {
        let bLo: number = cpu.getRegLo(rm, false);
        let bHi: number = is64 ? cpu.getRegHi(rm, false) : 0;
        if (op === 1) {
          bLo = (~bLo) >>> 0;
          bHi = is64 ? (~bHi) >>> 0 : 0;
        }
        if (o2 === 1) {
          if (is64) {
            addWithCarry64(bLo, bHi, 1, 0, 0);
            bLo = ARITH_OUT[0] as number;
            bHi = ARITH_OUT[1] as number;
          } else {
            bLo = (bLo + 1) >>> 0;
          }
        }
        cpu.setReg(rd, bLo, bHi, is64, false);
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Data-processing (2 source): UDIV / SDIV / LSLV / LSRV / ASRV / RORV
    if ((word & 0x7fe00000) === 0x1ac00000) {
      const opcode: number = (word >>> 10) & 0x3f;
      const aLo: number = cpu.getRegLo(rn, false);
      const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      const bLo: number = cpu.getRegLo(rm, false);
      const bHi: number = is64 ? cpu.getRegHi(rm, false) : 0;
      if (opcode === 2) {
        arm64Udiv(aLo, aHi, bLo, bHi, is64);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, is64, false);
      } else if (opcode === 3) {
        arm64Sdiv(aLo, aHi, bLo, bHi, is64);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, is64, false);
      } else if (opcode >= 8 && opcode <= 11) {
        const shiftType: number = opcode - 8;
        if (is64) {
          shift64(aLo, aHi, shiftType, bLo & 63);
          cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
        } else {
          cpu.setReg(rd, shift32(aLo, shiftType, bLo & 31), 0, false, false);
        }
      } else {
        return setIllegal(cpu, pc);
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Data-processing (1 source): RBIT / REV16 / REV32 / REV / CLZ / CLS
    if ((word & 0x7fe00000) === 0x5ac00000) {
      const opcode2: number = (word >>> 16) & 0x1f;
      const opcode: number = (word >>> 10) & 0x3f;
      if (opcode2 !== 0) return setIllegal(cpu, pc);
      const aLo: number = cpu.getRegLo(rn, false);
      const aHi: number = is64 ? cpu.getRegHi(rn, false) : 0;
      if (opcode === 0) {
        // RBIT
        if (is64) cpu.setReg(rd, rbit32(aHi), rbit32(aLo), true, false);
        else cpu.setReg(rd, rbit32(aLo), 0, false, false);
      } else if (opcode === 1) {
        // REV16
        cpu.setReg(rd, rev16_32(aLo), is64 ? rev16_32(aHi) : 0, is64, false);
      } else if (opcode === 2) {
        // REV32 (64-bit) / REV (32-bit)
        cpu.setReg(rd, rev32_32(aLo), is64 ? rev32_32(aHi) : 0, is64, false);
      } else if (opcode === 3 && is64) {
        // REV (64-bit)
        cpu.setReg(rd, rev32_32(aHi), rev32_32(aLo), true, false);
      } else if (opcode === 4) {
        // CLZ
        cpu.setReg(rd, is64 ? i64Clz(aLo, aHi) : Math.clz32(aLo >>> 0), 0, is64, false);
      } else if (opcode === 5) {
        // CLS
        cpu.setReg(rd, is64 ? cls64(aLo, aHi) : cls32(aLo), 0, is64, false);
      } else {
        return setIllegal(cpu, pc);
      }
      cpu.setPc(nextPc);
      return STEP_OK;
    }

    // Data-processing (3 source): MADD / MSUB / SMADDL / SMSUBL / SMULH / UMADDL / UMSUBL / UMULH
    if ((word & 0x7f000000) === 0x1b000000) {
      const op31: number = (word >>> 21) & 7;
      const o0: number = (word >>> 15) & 1;
      const ra: number = (word >>> 10) & 31;
      const nLo: number = cpu.getRegLo(rn, false);
      const nHi: number = cpu.getRegHi(rn, false);
      const mLo: number = cpu.getRegLo(rm, false);
      const mHi: number = cpu.getRegHi(rm, false);
      const aLo: number = cpu.getRegLo(ra, false);
      const aHi: number = cpu.getRegHi(ra, false);

      if (op31 === 0) {
        // MADD (o0=0) / MSUB (o0=1)
        if (!is64) {
          const prod: number = Math.imul(nLo | 0, mLo | 0) >>> 0;
          const res: number = o0 === 0 ? ((aLo + prod) >>> 0) : ((aLo - prod) >>> 0);
          cpu.setReg(rd, res, 0, false, false);
        } else {
          i64Mul(nLo, nHi, mLo, mHi);
          const pLo: number = I64_OUT[0] as number;
          const pHi: number = I64_OUT[1] as number;
          if (o0 === 0) addWithCarry64(aLo, aHi, pLo, pHi, 0);
          else addWithCarry64(aLo, aHi, (~pLo) >>> 0, (~pHi) >>> 0, 1);
          cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
        }
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      if (is64 && (op31 === 1 || op31 === 5)) {
        // SMADDL/SMSUBL (op31=1) and UMADDL/UMSUBL (op31=5)
        const signed: boolean = op31 === 1;
        const sNHi: number = signed && (nLo & 0x80000000) !== 0 ? 0xffffffff : 0;
        const sMHi: number = signed && (mLo & 0x80000000) !== 0 ? 0xffffffff : 0;
        i64Mul(nLo, sNHi, mLo, sMHi);
        const pLo: number = I64_OUT[0] as number;
        const pHi: number = I64_OUT[1] as number;
        if (o0 === 0) addWithCarry64(aLo, aHi, pLo, pHi, 0);
        else addWithCarry64(aLo, aHi, (~pLo) >>> 0, (~pHi) >>> 0, 1);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      if (is64 && (op31 === 2 || op31 === 6) && o0 === 0) {
        // SMULH (op31=2) / UMULH (op31=6)
        if (op31 === 2) smulh64(nLo, nHi, mLo, mHi);
        else umulh64(nLo, nHi, mLo, mHi);
        cpu.setReg(rd, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
        cpu.setPc(nextPc);
        return STEP_OK;
      }
      return setIllegal(cpu, pc);
    }

    return setIllegal(cpu, pc);
  }

  // -------------------------------------------------------------------------
  // 5. Data Processing — Scalar FP and Advanced SIMD: op0 = x111
  // -------------------------------------------------------------------------
  if ((op0 & 0x7) === 0x7) {
    const st: number = execSimdFp(word, cpu);
    if (st === STEP_OK) cpu.setPc(nextPc);
    return st;
  }

  return setIllegal(cpu, pc);
}
