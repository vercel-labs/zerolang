#!/usr/bin/env python3
"""Run one hand-written arm64 leaf under Unicorn and print the reply as JSON.

This is the leaf, trace, and debug backend for the arm64 tests: it executes raw bytes the
caller supplies and never assembles, patches, or relocates them. The request arrives as
JSON on standard input and the reply leaves as JSON on standard output, so the TypeScript
side needs no native binding and nothing about this process is linked into `dist`.

The leaf ABI is `x0` = the buffer, `x1` = its length, and the return value in `x0`. The
buffer lives at DATA_BASE and is the only memory the code may read or write besides the
code page and its own stack. A read or write outside those ranges faults, which is how a
leaf that runs off its buffer is caught instead of reading zeros.
"""

import json
import resource
import sys

from unicorn import (
    Uc,
    UC_ARCH_ARM64,
    UC_MODE_ARM,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

CODE_BASE = 0x10000
CODE_SIZE = 0x10000
DATA_BASE = 0x20000
DATA_SIZE = 0x10000
STACK_BASE = 0x30000
STACK_SIZE = 0x8000
STACK_TOP = STACK_BASE + STACK_SIZE
SENTINEL = 0x40000

TRACE_REGISTERS = ("x0", "x1", "x2", "x3")
TRACE_LIMIT = 4096
REG_IDS = {
    "x0": UC_ARM64_REG_X0,
    "x1": UC_ARM64_REG_X1,
    "x2": UC_ARM64_REG_X2,
    "x3": UC_ARM64_REG_X3,
}


def signed64(value):
    value &= 0xFFFFFFFFFFFFFFFF
    if value & 0x8000000000000000:
        return value - 0x10000000000000000
    return value


def hex64(value):
    return "0x%x" % (value & 0xFFFFFFFFFFFFFFFF)


def read_hex(text, name):
    clean = "".join(text.split())
    if len(clean) % 2 != 0:
        raise ValueError(name + " is not a whole number of bytes")
    try:
        return bytes.fromhex(clean)
    except ValueError:
        raise ValueError(name + " is not hex")


def uses_sp_base(word):
    """Return True if an A64 instruction is a load/store whose base register Rn is SP (31)."""
    if (word & 0x0A000000) != 0x08000000:
        return False
    if ((word >> 5) & 0x1F) != 31:
        return False
    if (word & 0x3B000000) == 0x18000000:  # PC-relative literal load
        return False
    if (word & 0xFFC00000) == 0xF9800000:  # PRFM (unsigned offset)
        return False
    if (word & 0xFFE00C00) in (0xF8800000, 0xF8A00800):  # PRFUM / PRFM (register)
        return False
    return True


def run(request):
    code = read_hex(request.get("code", ""), "code")
    data = read_hex(request.get("input", ""), "input")
    max_steps = int(request.get("max_steps", 0))
    timeout_us = int(request.get("timeout_us", 0))
    wants_trace = bool(request.get("trace", False))
    breaks = set(CODE_BASE + int(offset) for offset in request.get("breaks", []))
    watch = request.get("watch", [])

    if len(code) == 0:
        raise ValueError("code is empty")
    if len(code) > CODE_SIZE:
        raise ValueError("code is larger than %d bytes" % CODE_SIZE)
    if len(data) > DATA_SIZE:
        raise ValueError("input is larger than %d bytes" % DATA_SIZE)
    if len(code) % 4 != 0:
        raise ValueError("code is not a whole number of arm64 instructions")

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(CODE_BASE, CODE_SIZE, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_map(DATA_BASE, DATA_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_write(CODE_BASE, code)
    if len(data) > 0:
        uc.mem_write(DATA_BASE, data)
    uc.reg_write(UC_ARM64_REG_X0, DATA_BASE)
    uc.reg_write(UC_ARM64_REG_X1, len(data))
    uc.reg_write(UC_ARM64_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
    uc.reg_write(UC_ARM64_REG_NZCV, 0)

    trace = []
    stops = []
    state = {"stopped": False, "intr": 0, "steps": 0, "fault": ""}

    def stop_registers():
        return {
            "x0": hex64(uc.reg_read(UC_ARM64_REG_X0)),
            "x1": hex64(uc.reg_read(UC_ARM64_REG_X1)),
            "x2": hex64(uc.reg_read(UC_ARM64_REG_X2)),
            "x3": hex64(uc.reg_read(UC_ARM64_REG_X3)),
            "sp": hex64(uc.reg_read(UC_ARM64_REG_SP)),
            "nzcv": hex64(uc.reg_read(UC_ARM64_REG_NZCV)),
        }

    def on_code(uc_, address, size, user):
        if address in breaks:
            stops.append(
                {
                    "kind": "breakpoint",
                    "pc": hex64(address),
                    "offset": address - CODE_BASE,
                    "addr": address,
                    "size": size,
                    "registers": stop_registers(),
                }
            )
            state["stopped"] = True
            uc_.emu_stop()
            return
        if (uc_.reg_read(UC_ARM64_REG_SP) & 0xF) != 0 and size == 4:
            word = int.from_bytes(uc_.mem_read(address, 4), "little")
            if uses_sp_base(word):
                state["fault"] = "SP alignment fault at " + hex64(address)
                uc_.emu_stop()
                return
        state["steps"] += 1
        if wants_trace and len(trace) < TRACE_LIMIT:
            step = {"offset": address - CODE_BASE, "pc": hex64(address), "size": size}
            for name in TRACE_REGISTERS:
                step[name] = hex64(uc_.reg_read(REG_IDS[name]))
            step["sp"] = hex64(uc_.reg_read(UC_ARM64_REG_SP))
            step["nzcv"] = hex64(uc_.reg_read(UC_ARM64_REG_NZCV))
            trace.append(step)

    def watched(kind, address, size, access):
        for slot in watch:
            begin = int(slot["addr"])
            end = begin + int(slot.get("size", 1))
            overlaps = address < end and address + size > begin
            if overlaps and slot.get("access", "w") in (access, "rw"):
                stops.append(
                    {
                        "kind": kind,
                        "addr": address,
                        "size": size,
                        "pc": hex64(uc.reg_read(UC_ARM64_REG_PC)),
                        "offset": uc.reg_read(UC_ARM64_REG_PC) - CODE_BASE,
                        "registers": stop_registers(),
                    }
                )
                state["stopped"] = True
                uc.emu_stop()
                return

    def on_mem_write(uc_, access, address, size, value, user):
        watched("watch-write", address, size, "w")

    def on_mem_read(uc_, access, address, size, value, user):
        watched("watch-read", address, size, "r")

    def on_intr(uc_, intno, user):
        state["intr"] = intno
        state["stopped"] = True
        uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_INTR, on_intr)
    if len(watch) > 0:
        uc.hook_add(UC_HOOK_MEM_WRITE, on_mem_write)
        uc.hook_add(UC_HOOK_MEM_READ, on_mem_read)

    outcome = "returned"
    detail = ""
    try:
        uc.emu_start(CODE_BASE, SENTINEL, timeout_us, max_steps)
    except Exception as error:  # UcError and its errno are the only expected kind here.
        text = str(error)
        if "timeout" in text.lower():
            outcome = "timeout"
        elif "interrupt" in text.lower() or state["intr"]:
            outcome = "trap"
        else:
            outcome = "fault"
        detail = text

    if outcome == "returned":
        pc = uc.reg_read(UC_ARM64_REG_PC)
        if state["fault"]:
            outcome = "fault"
            detail = state["fault"]
        elif state["intr"]:
            outcome = "trap"
            detail = "interrupt %d" % state["intr"]
        elif state["stopped"]:
            outcome = "stopped"
        elif pc != SENTINEL:
            if max_steps > 0 and state["steps"] >= max_steps:
                outcome = "step-limit"
                detail = "stopped at " + hex64(pc) + " after %d instructions" % max_steps
            else:
                outcome = "timeout"
                detail = "stopped at " + hex64(pc) + " after %d us" % timeout_us

    result = uc.reg_read(UC_ARM64_REG_X0)
    memory = bytes(uc.mem_read(DATA_BASE, len(data))) if len(data) > 0 else b""
    clean = outcome in ("returned", "stopped")
    reply = {
        "ok": clean,
        "outcome": outcome,
        "result": hex64(result),
        "resultDec": str(signed64(result)),
        "exit": result & 0xFF,
        "steps": state["steps"],
        "trace": trace,
        "traceTruncated": state["steps"] > len(trace) and wants_trace,
        "memory": memory.hex(),
        "stops": stops,
        "detail": detail,
    }
    return reply


def main():
    # The backend runs this process in a sandbox already; these limits bound what a bug in
    # this file can cost even when it does not.
    try:
        resource.setrlimit(resource.RLIMIT_AS, (6 * 1024 * 1024 * 1024, 6 * 1024 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    except (ValueError, OSError):
        pass
    try:
        request = json.loads(sys.stdin.read())
    except ValueError as error:
        json.dump({"ok": False, "error": "request-not-json", "detail": str(error)}, sys.stdout)
        return 2
    try:
        reply = run(request)
    except Exception as error:
        json.dump({"ok": False, "error": "runner-failed", "detail": str(error)}, sys.stdout)
        return 2
    json.dump(reply, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
