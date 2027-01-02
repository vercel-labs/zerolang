/**
 * Page-granular virtual address space for the built-in AArch64 emulator.
 *
 * Enforces exact W^X / read / write / execute permissions per 4 KiB page, guard pages with
 * `PERM_NONE`, total mapped memory caps (`rssBytes`), region tables matching `guest-exec`,
 * and hardware watchpoint range checks.
 */
import type { GuestRegion } from "../../host/protocol.ts";
import { formatAddr } from "./arith.ts";

export const EMU_PAGE_SIZE: number = 4096;
export const EMU_PAGE_MASK: number = 4095;

export const PERM_NONE: number = 0;
export const PERM_R: number = 1;
export const PERM_W: number = 2;
export const PERM_X: number = 4;

export const SIGSEGV: number = 11;
export const SIGBUS: number = 7;

export const SEGV_MAPERR: number = 1;
export const SEGV_ACCERR: number = 2;
export const BUS_ADRALN: number = 1;

export type PageEntry = {
  data: Uint8Array;
  perms: number;
  everWritable: boolean;
};

export type WatchSlotSpec = {
  slot: number;
  addr: number;
  len: number;
  /** True for `read-write`, false for `write`-only. */
  onRead: boolean;
};

export type WatchTrigger = {
  slot: number;
  addr: number;
};

export type MemFault = {
  signal: number;
  code: number;
  addr: number;
};

/** Scratch buffer for 64-bit memory reads: `[lo, hi]`. */
export const MEM_U64: Uint32Array = new Uint32Array(2);

function permsLabel(perms: number): string {
  if (perms === PERM_NONE) return "none";
  if ((perms & PERM_X) !== 0) return "rx";
  if ((perms & PERM_W) !== 0) return "rw";
  return "r";
}

export class EmuMemory {
  private readonly pages: Map<number, PageEntry> = new Map<number, PageEntry>();
  public readonly regions: GuestRegion[] = [];
  public readonly maxBytes: number;
  public mappedBytes: number = 0;
  public lastFault: MemFault | null = null;
  public readonly watchSlots: WatchSlotSpec[] = [];
  public readonly pendingWatches: WatchTrigger[] = [];
  public mmapCursor: number = 0x40000000;
  public brkBase: number = 0x50000000;
  public brkCurrent: number = 0x50000000;
  public brkLimit: number = 0x58000000;
  /** Wall-clock deadline in epoch ms (`0` = disabled); checked inside bulk page loops. */
  public deadlineMs: number = 0;
  /** Set to true when a bulk page loop aborts due to `deadlineMs`. */
  public timedOut: boolean = false;
  /** Page indices originally mapped as executable image code (`fileOffset !== null`). */
  public readonly verifiedExecPages: Set<number> = new Set<number>();
  /** Page indices originally mapped as immutable guard pages (`PERM_NONE`). */
  public readonly guardPages: Set<number> = new Set<number>();
  /** Executable pages whose protections or mappings were modified at runtime (mprotect/munmap/mmap). */
  public readonly taintedExecPages: Set<number> = new Set<number>();
  /** Set to true when any executable image page is re-protected writable/unmapped/remapped or a writable page becomes executable. */
  public execCodeTampered: boolean = false;

  constructor(maxBytes: number) {
    this.maxBytes = maxBytes;
  }

  public addRegionRecord(
    name: string,
    perms: number,
    base: number,
    size: number,
    fileOffset: number | null,
  ): void {
    this.regions.push({
      name,
      base: formatAddr(base),
      size,
      perms: permsLabel(perms),
      fileOffset,
    });
    if ((perms & PERM_X) !== 0 && fileOffset !== null && size > 0) {
      const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
      const numPages: number = Math.ceil(size / EMU_PAGE_SIZE);
      for (let i = 0; i < numPages; i++) {
        this.verifiedExecPages.add(startPage + i);
      }
    } else if (perms === PERM_NONE && size > 0) {
      const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
      const numPages: number = Math.ceil(size / EMU_PAGE_SIZE);
      for (let i = 0; i < numPages; i++) {
        this.guardPages.add(startPage + i);
      }
    }
  }

  /**
   * Returns true when `[base, base + size)` overlaps any originally mapped executable image page
   * or immutable guard page. Iterates the smaller set so huge ranges complete in bounded time.
   */
  public overlapsProtectedPage(base: number, size: number): boolean {
    if (base < 0 || size <= 0 || !Number.isSafeInteger(base) || !Number.isSafeInteger(size)) {
      return false;
    }
    const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
    const numPages: number = Math.ceil(size / EMU_PAGE_SIZE);
    if (numPages <= 0) return false;
    const endPage: number = startPage + numPages;
    const protectedCount: number = this.verifiedExecPages.size + this.guardPages.size;
    if (numPages <= protectedCount) {
      for (let i = 0; i < numPages; i++) {
        const idx: number = startPage + i;
        if (this.verifiedExecPages.has(idx) || this.guardPages.has(idx)) {
          return true;
        }
      }
      return false;
    }
    for (const idx of this.verifiedExecPages) {
      if (idx >= startPage && idx < endPage) return true;
    }
    for (const idx of this.guardPages) {
      if (idx >= startPage && idx < endPage) return true;
    }
    return false;
  }

  /** Returns true when `addr` lies on an untainted executable page and no runtime code tampering occurred. */
  public isVerifiedExecPageIntact(addr: number): boolean {
    if (this.execCodeTampered) return false;
    const idx: number = Math.floor(addr / EMU_PAGE_SIZE);
    return !this.taintedExecPages.has(idx);
  }

  /** Reads one byte at `addr` without mutating fault state or firing watchpoints, or `-1`. */
  public peekByte(addr: number): number {
    if (addr < 0 || !Number.isSafeInteger(addr)) return -1;
    const idx: number = Math.floor(addr / EMU_PAGE_SIZE);
    const page = this.pages.get(idx);
    if (page === undefined || (page.perms & PERM_R) === 0 || page.data.length < EMU_PAGE_SIZE) return -1;
    return page.data[addr & EMU_PAGE_MASK] as number;
  }

  /** Reads up to `len` bytes from `addr` as lowercase hex without firing watchpoints; stops at first unmapped byte. */
  public peekHex(addr: number, len: number): string {
    let hex = "";
    for (let b = 0; b < len; b++) {
      const v = this.peekByte(addr + b);
      if (v < 0) break;
      hex += (v < 16 ? "0" : "") + v.toString(16);
    }
    return hex;
  }

  /** Reads up to `count` little-endian 64-bit words starting at `sp` without firing watchpoints; stops at first unmapped byte. */
  public peekU64Words(sp: number, count: number): string[] {
    const out: string[] = [];
    for (let w = 0; w < count; w++) {
      let lo = 0;
      let hi = 0;
      let okWord = true;
      for (let b = 0; b < 4; b++) {
        const bv = this.peekByte(sp + w * 8 + b);
        if (bv < 0) { okWord = false; break; }
        lo = (lo | (bv << (b * 8))) >>> 0;
      }
      if (!okWord) break;
      for (let b = 0; b < 4; b++) {
        const bv = this.peekByte(sp + w * 8 + 4 + b);
        if (bv < 0) { okWord = false; break; }
        hi = (hi | (bv << (b * 8))) >>> 0;
      }
      if (!okWord) break;
      const uLo = lo >>> 0;
      const uHi = hi >>> 0;
      out.push(uHi === 0 ? "0x" + uLo.toString(16) : "0x" + uHi.toString(16) + uLo.toString(16).padStart(8, "0"));
    }
    return out;
  }

  /** Reads the 4-byte little-endian instruction word at `addr` without mutating fault state, or `-1`. */
  public peekInsnWord(addr: number): number {
    if (addr < 0 || (addr & 3) !== 0) return -1;
    const idx: number = Math.floor(addr / EMU_PAGE_SIZE);
    const page = this.pages.get(idx);
    if (page === undefined || page.data.length < EMU_PAGE_SIZE) return -1;
    const off: number = addr & EMU_PAGE_MASK;
    return (
      ((page.data[off] as number) |
        ((page.data[off + 1] as number) << 8) |
        ((page.data[off + 2] as number) << 16) |
        ((page.data[off + 3] as number) << 24)) >>>
      0
    );
  }

  public hasPage(pageIndex: number): boolean {
    return this.pages.has(pageIndex);
  }

  /**
   * Maps `[base, base + size)` strictly into fresh, currently-unmapped, page-aligned pages.
   * Refuses without modifying any page if any page in the range is already mapped (including
   * read-only or `PERM_NONE` guard pages) or if arguments are not page-aligned safe integers.
   */
  public mapFreshPages(base: number, size: number, perms: number, countTowardsRss: boolean = true): boolean {
    if (
      !Number.isSafeInteger(base) ||
      !Number.isSafeInteger(size) ||
      base < EMU_PAGE_SIZE ||
      size <= 0 ||
      base % EMU_PAGE_SIZE !== 0 ||
      size % EMU_PAGE_SIZE !== 0 ||
      !Number.isSafeInteger(base + size)
    ) {
      return false;
    }
    const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
    const numPages: number = size / EMU_PAGE_SIZE;
    const maxPages: number = Math.ceil(this.maxBytes / EMU_PAGE_SIZE);
    if (numPages <= 0 || numPages > maxPages + 64) {
      return false;
    }
    if (countTowardsRss && perms !== PERM_NONE && numPages > maxPages) {
      return false;
    }
    for (let i = 0; i < numPages; i++) {
      if ((i & 1023) === 0 && this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
        this.timedOut = true;
        return false;
      }
      if (this.pages.has(startPage + i)) {
        return false;
      }
    }
    return this.mapPages(base, size, perms, countTowardsRss);
  }

  /** Maps `[base, base + size)` (page-aligned) with `perms`. Guard pages (`PERM_NONE`) allocate no backing data beyond a shared zero sentinel. */
  public mapPages(base: number, size: number, perms: number, countTowardsRss: boolean = true): boolean {
    if (base < 0 || size <= 0 || !Number.isSafeInteger(base) || !Number.isSafeInteger(size)) {
      return false;
    }
    const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
    const numPages: number = Math.ceil(size / EMU_PAGE_SIZE);
    const maxPages: number = Math.ceil(this.maxBytes / EMU_PAGE_SIZE);
    if (numPages <= 0 || numPages > maxPages + 64) {
      return false;
    }
    if (countTowardsRss && perms !== PERM_NONE && numPages > maxPages) {
      return false;
    }
    let totalNewEntries: number = 0;
    let newBackedPages: number = 0;
    for (let i = 0; i < numPages; i++) {
      if ((i & 1023) === 0 && this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
        this.timedOut = true;
        return false;
      }
      const existing = this.pages.get(startPage + i);
      if (existing === undefined) {
        totalNewEntries++;
        if (perms !== PERM_NONE) newBackedPages++;
      } else if (existing.data.length === 0 && perms !== PERM_NONE) {
        newBackedPages++;
      }
    }
    if (this.pages.size + totalNewEntries > maxPages + 256) {
      return false;
    }
    if (countTowardsRss && this.mappedBytes + newBackedPages * EMU_PAGE_SIZE > this.maxBytes) {
      return false;
    }
    for (let i = 0; i < numPages; i++) {
      if ((i & 1023) === 0 && this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
        this.timedOut = true;
        return false;
      }
      const idx: number = startPage + i;
      const isWritable = (perms & PERM_W) !== 0;
      if (this.verifiedExecPages.has(idx)) {
        this.taintedExecPages.add(idx);
        this.execCodeTampered = true;
      }
      const existing = this.pages.get(idx);
      if (existing === undefined) {
        const data: Uint8Array = perms === PERM_NONE ? new Uint8Array(0) : new Uint8Array(EMU_PAGE_SIZE);
        this.pages.set(idx, { data, perms, everWritable: isWritable });
        if (countTowardsRss && perms !== PERM_NONE) {
          this.mappedBytes += EMU_PAGE_SIZE;
        }
      } else {
        if (existing.data.length === 0 && perms !== PERM_NONE) {
          existing.data = new Uint8Array(EMU_PAGE_SIZE);
          if (countTowardsRss) this.mappedBytes += EMU_PAGE_SIZE;
        }
        if (isWritable) existing.everWritable = true;
        existing.perms = perms;
      }
    }
    return true;
  }

  public protectPages(base: number, size: number, perms: number): boolean {
    if (base < 0 || size <= 0 || !Number.isSafeInteger(base) || !Number.isSafeInteger(size)) {
      return false;
    }
    const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
    const numPages: number = Math.ceil(size / EMU_PAGE_SIZE);
    if (numPages <= 0 || numPages > this.pages.size) {
      return false;
    }
    let newlyBacked: number = 0;
    for (let i = 0; i < numPages; i++) {
      if ((i & 1023) === 0 && this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
        this.timedOut = true;
        return false;
      }
      const page = this.pages.get(startPage + i);
      if (page === undefined) return false;
      if (page.data.length === 0 && perms !== PERM_NONE) newlyBacked++;
    }
    if (this.mappedBytes + newlyBacked * EMU_PAGE_SIZE > this.maxBytes) {
      return false;
    }
    for (let i = 0; i < numPages; i++) {
      if ((i & 1023) === 0 && this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
        this.timedOut = true;
        return false;
      }
      const idx: number = startPage + i;
      const page = this.pages.get(idx) as PageEntry;
      if (page.data.length === 0 && perms !== PERM_NONE) {
        page.data = new Uint8Array(EMU_PAGE_SIZE);
        this.mappedBytes += EMU_PAGE_SIZE;
      }
      const becomingWritable = (perms & PERM_W) !== 0;
      const becomingExec = (perms & PERM_X) !== 0;
      const wasExec = (page.perms & PERM_X) !== 0;
      if (becomingWritable) {
        page.everWritable = true;
      }
      if (
        (this.verifiedExecPages.has(idx) && (becomingWritable || page.everWritable || this.taintedExecPages.has(idx))) ||
        (wasExec && becomingWritable) ||
        (becomingExec && page.everWritable)
      ) {
        this.taintedExecPages.add(idx);
        this.execCodeTampered = true;
      }
      page.perms = perms;
    }
    return true;
  }

  public unmapPages(base: number, size: number): void {
    if (base < 0 || size <= 0 || !Number.isSafeInteger(base) || !Number.isSafeInteger(size)) {
      return;
    }
    const startPage: number = Math.floor(base / EMU_PAGE_SIZE);
    const numPages: number = Math.ceil(size / EMU_PAGE_SIZE);
    const endPage: number = startPage + numPages;
    if (numPages > this.pages.size) {
      const toDelete: number[] = [];
      for (const idx of this.pages.keys()) {
        if (idx >= startPage && idx < endPage) toDelete.push(idx);
      }
      for (let i = 0; i < toDelete.length; i++) {
        const idx: number = toDelete[i] as number;
        if (this.verifiedExecPages.has(idx)) {
          this.taintedExecPages.add(idx);
          this.execCodeTampered = true;
        }
        const page = this.pages.get(idx);
        if (page !== undefined) {
          if (page.data.length > 0 && this.mappedBytes >= EMU_PAGE_SIZE) {
            this.mappedBytes -= EMU_PAGE_SIZE;
          }
          this.pages.delete(idx);
        }
      }
      return;
    }
    for (let i = 0; i < numPages; i++) {
      const idx: number = startPage + i;
      if (this.verifiedExecPages.has(idx)) {
        this.taintedExecPages.add(idx);
        this.execCodeTampered = true;
      }
      const page = this.pages.get(idx);
      if (page !== undefined) {
        if (page.data.length > 0 && this.mappedBytes >= EMU_PAGE_SIZE) {
          this.mappedBytes -= EMU_PAGE_SIZE;
        }
        this.pages.delete(idx);
      }
    }
  }

  /** Allocates anonymous pages for `mmap` and returns the base VA, or `-1` if out of budget. */
  public allocAnonymous(size: number, perms: number): number {
    if (size <= 0 || !Number.isSafeInteger(size) || size > this.maxBytes) return -1;
    const aligned: number = Math.ceil(size / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    if (aligned <= 0 || aligned > this.maxBytes) return -1;
    let candidate: number = this.mmapCursor;
    // Skip any already-mapped pages.
    while (true) {
      if (this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
        this.timedOut = true;
        return -1;
      }
      const startPage: number = Math.floor(candidate / EMU_PAGE_SIZE);
      const numPages: number = aligned / EMU_PAGE_SIZE;
      let free: boolean = true;
      for (let i = 0; i < numPages; i++) {
        if ((i & 1023) === 0 && this.deadlineMs > 0 && Date.now() >= this.deadlineMs) {
          this.timedOut = true;
          return -1;
        }
        if (this.pages.has(startPage + i)) {
          candidate = (startPage + i + 1) * EMU_PAGE_SIZE;
          free = false;
          break;
        }
      }
      if (free) {
        if (candidate + aligned > 0x70000000) return -1;
        break;
      }
      if (candidate >= 0x70000000) return -1;
    }
    if (!this.mapFreshPages(candidate, aligned, perms, true)) {
      return -1;
    }
    this.mmapCursor = candidate + aligned + EMU_PAGE_SIZE; // Leave a 1-page gap.
    return candidate;
  }

  /** Loader helper: copies bytes directly into mapped pages ignoring guest write permission. */
  public loadBytes(addr: number, bytes: Uint8Array, srcOffset: number = 0, length: number = bytes.length): void {
    for (let i = 0; i < length; i++) {
      const a: number = addr + i;
      const page = this.pages.get(Math.floor(a / EMU_PAGE_SIZE));
      if (page !== undefined && page.data.length === EMU_PAGE_SIZE) {
        page.data[a & EMU_PAGE_MASK] = bytes[srcOffset + i] as number;
      }
    }
  }

  /** Loader helper: fills a range with a repeating pattern (e.g. `brk #0` trap padding). */
  public fillPattern(addr: number, length: number, pattern: readonly number[]): void {
    const plen: number = pattern.length;
    for (let i = 0; i < length; i++) {
      const a: number = addr + i;
      const page = this.pages.get(Math.floor(a / EMU_PAGE_SIZE));
      if (page !== undefined && page.data.length === EMU_PAGE_SIZE) {
        page.data[a & EMU_PAGE_MASK] = pattern[i % plen] as number;
      }
    }
  }

  private setFault(signal: number, code: number, addr: number): false {
    this.lastFault = { signal, code, addr };
    return false;
  }

  private checkWatch(addr: number, len: number, isWrite: boolean): void {
    if (this.watchSlots.length === 0) return;
    const end: number = addr + len;
    for (let i = 0; i < this.watchSlots.length; i++) {
      const w = this.watchSlots[i] as WatchSlotSpec;
      if (!isWrite && !w.onRead) continue;
      if (addr < w.addr + w.len && end > w.addr) {
        this.pendingWatches.push({ slot: w.slot, addr: w.addr });
      }
    }
  }

  /** Fetches a 32-bit little-endian instruction at `pc` (must be 4-byte aligned and `PERM_X`). */
  public fetchInsn(pc: number): number {
    if (pc < 0 || (pc & 3) !== 0) {
      this.setFault(SIGBUS, BUS_ADRALN, pc < 0 ? 0 : pc);
      return -1;
    }
    const page = this.pages.get(Math.floor(pc / EMU_PAGE_SIZE));
    if (page === undefined) {
      this.setFault(SIGSEGV, SEGV_MAPERR, pc);
      return -1;
    }
    if ((page.perms & PERM_X) === 0) {
      this.setFault(SIGSEGV, SEGV_ACCERR, pc);
      return -1;
    }
    const off: number = pc & EMU_PAGE_MASK;
    const d: Uint8Array = page.data;
    return (
      ((d[off] as number) |
        ((d[off + 1] as number) << 8) |
        ((d[off + 2] as number) << 16) |
        ((d[off + 3] as number) << 24)) >>>
      0
    );
  }

  public readU8(addr: number): number {
    if (addr < 0) {
      this.setFault(SIGSEGV, SEGV_MAPERR, 0);
      return -1;
    }
    const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
    if (page === undefined) {
      this.setFault(SIGSEGV, SEGV_MAPERR, addr);
      return -1;
    }
    if ((page.perms & PERM_R) === 0) {
      this.setFault(SIGSEGV, SEGV_ACCERR, addr);
      return -1;
    }
    this.checkWatch(addr, 1, false);
    return page.data[addr & EMU_PAGE_MASK] as number;
  }

  public readU16(addr: number): number {
    if (addr < 0) {
      this.setFault(SIGSEGV, SEGV_MAPERR, 0);
      return -1;
    }
    const off: number = addr & EMU_PAGE_MASK;
    if (off <= EMU_PAGE_SIZE - 2) {
      const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
      if (page === undefined) {
        this.setFault(SIGSEGV, SEGV_MAPERR, addr);
        return -1;
      }
      if ((page.perms & PERM_R) === 0) {
        this.setFault(SIGSEGV, SEGV_ACCERR, addr);
        return -1;
      }
      this.checkWatch(addr, 2, false);
      const d: Uint8Array = page.data;
      return ((d[off] as number) | ((d[off + 1] as number) << 8)) >>> 0;
    }
    const b0: number = this.readU8NoWatch(addr);
    if (b0 < 0) return -1;
    const b1: number = this.readU8NoWatch(addr + 1);
    if (b1 < 0) return -1;
    this.checkWatch(addr, 2, false);
    return (b0 | (b1 << 8)) >>> 0;
  }

  public readU32(addr: number): number {
    if (addr < 0) {
      this.setFault(SIGSEGV, SEGV_MAPERR, 0);
      return -1;
    }
    const off: number = addr & EMU_PAGE_MASK;
    if (off <= EMU_PAGE_SIZE - 4) {
      const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
      if (page === undefined) {
        this.setFault(SIGSEGV, SEGV_MAPERR, addr);
        return -1;
      }
      if ((page.perms & PERM_R) === 0) {
        this.setFault(SIGSEGV, SEGV_ACCERR, addr);
        return -1;
      }
      this.checkWatch(addr, 4, false);
      const d: Uint8Array = page.data;
      return (
        ((d[off] as number) |
          ((d[off + 1] as number) << 8) |
          ((d[off + 2] as number) << 16) |
          ((d[off + 3] as number) << 24)) >>>
        0
      );
    }
    const b0: number = this.readU8NoWatch(addr);
    if (b0 < 0) return -1;
    const b1: number = this.readU8NoWatch(addr + 1);
    if (b1 < 0) return -1;
    const b2: number = this.readU8NoWatch(addr + 2);
    if (b2 < 0) return -1;
    const b3: number = this.readU8NoWatch(addr + 3);
    if (b3 < 0) return -1;
    this.checkWatch(addr, 4, false);
    return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
  }

  /** Reads 64-bit little-endian integer into `MEM_U64[0..1]`; returns false on fault. */
  public readU64(addr: number): boolean {
    if (addr < 0) return this.setFault(SIGSEGV, SEGV_MAPERR, 0);
    const off: number = addr & EMU_PAGE_MASK;
    if (off <= EMU_PAGE_SIZE - 8) {
      const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
      if (page === undefined) return this.setFault(SIGSEGV, SEGV_MAPERR, addr);
      if ((page.perms & PERM_R) === 0) return this.setFault(SIGSEGV, SEGV_ACCERR, addr);
      this.checkWatch(addr, 8, false);
      const d: Uint8Array = page.data;
      MEM_U64[0] =
        ((d[off] as number) |
          ((d[off + 1] as number) << 8) |
          ((d[off + 2] as number) << 16) |
          ((d[off + 3] as number) << 24)) >>>
        0;
      MEM_U64[1] =
        ((d[off + 4] as number) |
          ((d[off + 5] as number) << 8) |
          ((d[off + 6] as number) << 16) |
          ((d[off + 7] as number) << 24)) >>>
        0;
      return true;
    }
    let lo: number = 0;
    let hi: number = 0;
    for (let i = 0; i < 4; i++) {
      const b: number = this.readU8NoWatch(addr + i);
      if (b < 0) return false;
      lo = (lo | (b << (i * 8))) >>> 0;
    }
    for (let i = 0; i < 4; i++) {
      const b: number = this.readU8NoWatch(addr + 4 + i);
      if (b < 0) return false;
      hi = (hi | (b << (i * 8))) >>> 0;
    }
    this.checkWatch(addr, 8, false);
    MEM_U64[0] = lo;
    MEM_U64[1] = hi;
    return true;
  }

  public writeU8(addr: number, val: number): boolean {
    if (addr < 0) return this.setFault(SIGSEGV, SEGV_MAPERR, 0);
    const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
    if (page === undefined) return this.setFault(SIGSEGV, SEGV_MAPERR, addr);
    if ((page.perms & PERM_W) === 0) return this.setFault(SIGSEGV, SEGV_ACCERR, addr);
    page.data[addr & EMU_PAGE_MASK] = val & 0xff;
    this.checkWatch(addr, 1, true);
    return true;
  }

  public writeU16(addr: number, val: number): boolean {
    if (addr < 0) return this.setFault(SIGSEGV, SEGV_MAPERR, 0);
    const off: number = addr & EMU_PAGE_MASK;
    if (off <= EMU_PAGE_SIZE - 2) {
      const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
      if (page === undefined) return this.setFault(SIGSEGV, SEGV_MAPERR, addr);
      if ((page.perms & PERM_W) === 0) return this.setFault(SIGSEGV, SEGV_ACCERR, addr);
      const d: Uint8Array = page.data;
      d[off] = val & 0xff;
      d[off + 1] = (val >>> 8) & 0xff;
      this.checkWatch(addr, 2, true);
      return true;
    }
    if (!this.checkWriteRange(addr, 2)) return false;
    this.writeU8NoWatch(addr, val & 0xff);
    this.writeU8NoWatch(addr + 1, (val >>> 8) & 0xff);
    this.checkWatch(addr, 2, true);
    return true;
  }

  public writeU32(addr: number, val: number): boolean {
    if (addr < 0) return this.setFault(SIGSEGV, SEGV_MAPERR, 0);
    const off: number = addr & EMU_PAGE_MASK;
    if (off <= EMU_PAGE_SIZE - 4) {
      const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
      if (page === undefined) return this.setFault(SIGSEGV, SEGV_MAPERR, addr);
      if ((page.perms & PERM_W) === 0) return this.setFault(SIGSEGV, SEGV_ACCERR, addr);
      const d: Uint8Array = page.data;
      d[off] = val & 0xff;
      d[off + 1] = (val >>> 8) & 0xff;
      d[off + 2] = (val >>> 16) & 0xff;
      d[off + 3] = (val >>> 24) & 0xff;
      this.checkWatch(addr, 4, true);
      return true;
    }
    if (!this.checkWriteRange(addr, 4)) return false;
    this.writeU8NoWatch(addr, val & 0xff);
    this.writeU8NoWatch(addr + 1, (val >>> 8) & 0xff);
    this.writeU8NoWatch(addr + 2, (val >>> 16) & 0xff);
    this.writeU8NoWatch(addr + 3, (val >>> 24) & 0xff);
    this.checkWatch(addr, 4, true);
    return true;
  }

  public writeU64(addr: number, lo: number, hi: number): boolean {
    if (addr < 0) return this.setFault(SIGSEGV, SEGV_MAPERR, 0);
    const off: number = addr & EMU_PAGE_MASK;
    if (off <= EMU_PAGE_SIZE - 8) {
      const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
      if (page === undefined) return this.setFault(SIGSEGV, SEGV_MAPERR, addr);
      if ((page.perms & PERM_W) === 0) return this.setFault(SIGSEGV, SEGV_ACCERR, addr);
      const d: Uint8Array = page.data;
      d[off] = lo & 0xff;
      d[off + 1] = (lo >>> 8) & 0xff;
      d[off + 2] = (lo >>> 16) & 0xff;
      d[off + 3] = (lo >>> 24) & 0xff;
      d[off + 4] = hi & 0xff;
      d[off + 5] = (hi >>> 8) & 0xff;
      d[off + 6] = (hi >>> 16) & 0xff;
      d[off + 7] = (hi >>> 24) & 0xff;
      this.checkWatch(addr, 8, true);
      return true;
    }
    if (!this.checkWriteRange(addr, 8)) return false;
    for (let i = 0; i < 4; i++) this.writeU8NoWatch(addr + i, (lo >>> (i * 8)) & 0xff);
    for (let i = 0; i < 4; i++) this.writeU8NoWatch(addr + 4 + i, (hi >>> (i * 8)) & 0xff);
    this.checkWatch(addr, 8, true);
    return true;
  }

  private readU8NoWatch(addr: number): number {
    const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
    if (page === undefined) {
      this.setFault(SIGSEGV, SEGV_MAPERR, addr);
      return -1;
    }
    if ((page.perms & PERM_R) === 0) {
      this.setFault(SIGSEGV, SEGV_ACCERR, addr);
      return -1;
    }
    return page.data[addr & EMU_PAGE_MASK] as number;
  }

  private checkWriteRange(addr: number, len: number): boolean {
    for (let i = 0; i < len; i++) {
      const a: number = addr + i;
      const page = this.pages.get(Math.floor(a / EMU_PAGE_SIZE));
      if (page === undefined) return this.setFault(SIGSEGV, SEGV_MAPERR, a);
      if ((page.perms & PERM_W) === 0) return this.setFault(SIGSEGV, SEGV_ACCERR, a);
    }
    return true;
  }

  private writeU8NoWatch(addr: number, val: number): void {
    const page = this.pages.get(Math.floor(addr / EMU_PAGE_SIZE));
    if (page !== undefined) {
      page.data[addr & EMU_PAGE_MASK] = val & 0xff;
    }
  }

  /** Syscall helper: reads `len` readable guest bytes page-wise (bounded to `maxLen`), or null on EFAULT. */
  public readGuestBytes(addr: number, len: number, maxLen: number = 4 * 1024 * 1024): Uint8Array | null {
    if (addr < 0 || len < 0 || len > maxLen || !Number.isSafeInteger(addr + len)) return null;
    if (len === 0) return new Uint8Array(0);
    const firstPage: number = Math.floor(addr / EMU_PAGE_SIZE);
    const lastPage: number = Math.floor((addr + len - 1) / EMU_PAGE_SIZE);
    for (let p = firstPage; p <= lastPage; p++) {
      const page = this.pages.get(p);
      if (page === undefined || (page.perms & PERM_R) === 0) return null;
    }
    const out = new Uint8Array(len);
    let copied: number = 0;
    let curAddr: number = addr;
    while (copied < len) {
      const page = this.pages.get(Math.floor(curAddr / EMU_PAGE_SIZE)) as PageEntry;
      const pageOff: number = curAddr & EMU_PAGE_MASK;
      const avail: number = EMU_PAGE_SIZE - pageOff;
      const rem: number = len - copied;
      const take: number = rem < avail ? rem : avail;
      out.set(page.data.subarray(pageOff, pageOff + take), copied);
      copied += take;
      curAddr += take;
    }
    return out;
  }

  /** Syscall helper: reads a NUL-terminated UTF-8 string up to `maxLen` bytes, or null on EFAULT. */
  public readCString(addr: number, maxLen: number = 4096): string | null {
    if (addr < 0) return null;
    const bytes: number[] = [];
    let foundNul: boolean = false;
    for (let i = 0; i < maxLen; i++) {
      const a: number = addr + i;
      const page = this.pages.get(Math.floor(a / EMU_PAGE_SIZE));
      if (page === undefined || (page.perms & PERM_R) === 0) return null;
      const b: number = page.data[a & EMU_PAGE_MASK] as number;
      if (b === 0) {
        foundNul = true;
        break;
      }
      bytes.push(b);
    }
    if (!foundNul) return null;
    return new TextDecoder("utf-8").decode(Uint8Array.from(bytes));
  }

  /** Syscall helper: returns true iff `[addr, addr + len)` is mapped and writable. */
  public canWriteRange(addr: number, len: number): boolean {
    if (addr < 0 || len < 0 || !Number.isSafeInteger(addr + len)) return false;
    if (len === 0) return true;
    const firstPage: number = Math.floor(addr / EMU_PAGE_SIZE);
    const lastPage: number = Math.floor((addr + len - 1) / EMU_PAGE_SIZE);
    for (let p = firstPage; p <= lastPage; p++) {
      const page = this.pages.get(p);
      if (page === undefined || (page.perms & PERM_W) === 0) return false;
    }
    return true;
  }

  /** Syscall helper: writes `src[0..len)` page-wise into writable guest memory, or false on EFAULT. */
  public writeGuestBytes(addr: number, src: Uint8Array, len: number = src.length): boolean {
    if (len > src.length || !this.canWriteRange(addr, len)) return false;
    let copied: number = 0;
    let curAddr: number = addr;
    while (copied < len) {
      const page = this.pages.get(Math.floor(curAddr / EMU_PAGE_SIZE)) as PageEntry;
      const pageOff: number = curAddr & EMU_PAGE_MASK;
      const avail: number = EMU_PAGE_SIZE - pageOff;
      const rem: number = len - copied;
      const take: number = rem < avail ? rem : avail;
      page.data.set(src.subarray(copied, copied + take), pageOff);
      copied += take;
      curAddr += take;
    }
    return true;
  }

  /** Reads up to 64 readable bytes starting at `sp` as lowercase hex for fault reports. */
  public dumpStackHex(sp: number): string {
    if (sp < 0) return "";
    let out: string = "";
    for (let i = 0; i < 64; i++) {
      const a: number = sp + i;
      const page = this.pages.get(Math.floor(a / EMU_PAGE_SIZE));
      if (page === undefined || (page.perms & PERM_R) === 0) break;
      out += (page.data[a & EMU_PAGE_MASK] as number).toString(16).padStart(2, "0");
    }
    return out;
  }
}
