/**
 * Verbatim hand-authored OS-free portable `arch-aarch64` pilot cores (`cat`, `echo`).
 *
 * Every byte is authored directly in hex with ZERO OS bytes, ZERO Mach-O/ELF/PE headers,
 * and ZERO raw `svc` syscalls. Each core passes both Phase 2 `verifyCore` and Phase 3
 * `verifyWriteSafety` (`isa: "aarch64"`, `write_safety: "proved-in-bounds"`) and runs
 * byte-for-byte identically on the Phase 5 virtual host, Linux AArch64, macOS Apple Silicon,
 * and Windows ARM64.
 */
import { parseHexInput } from "../verify/parse-hex.ts";
import type { PortablePilotSpec } from "./portable-pilots.ts";

/**
 * `portable_cat` (`arch-aarch64`, 56 B): copies stdin (handle 0) to stdout (handle 1)
 * in 4,096-byte chunks using `HostContext.scratch_ptr` and exits 0 via `host_exit`.
 */
export const PORTABLE_CAT_ARM64: PortablePilotSpec = {
  name: "cat",
  allowedHostSlots: ["host_exit", "host_read", "host_write"],
  hex: `
13 14 40 f9                    ; 00: ldr x19, [x0, #40]          ; scratch_ptr
; .read_loop (0x04):
00 00 80 d2                    ; 04: mov x0, #0                  ; STDIN (0)
e1 03 13 aa                    ; 08: mov x1, x19                 ; buf = scratch
02 00 82 d2                    ; 0c: mov x2, #4096               ; len = 4096
f4 ff ff 97                    ; 10: bl -0x20 (host_read)
1f 00 00 f1                    ; 14: cmp x0, #0
cd 00 00 54                    ; 18: b.le +0x18 -> 0x30 (.done)
e2 03 00 aa                    ; 1c: mov x2, x0                  ; bytes_read
20 00 80 d2                    ; 20: mov x0, #1                  ; STDOUT (1)
e1 03 13 aa                    ; 24: mov x1, x19
ea ff ff 97                    ; 28: bl -0x30 (host_write)
f6 ff ff 17                    ; 2c: b -0x28 -> 0x04 (.read_loop)
; .done (0x30):
00 00 80 d2                    ; 30: mov x0, #0                  ; exit code 0
ef ff ff 97                    ; 34: bl -0x10 (host_exit)
`,
};

/**
 * `portable_echo` (`arch-aarch64`, 124 B): writes `argv[1..argc-1]` separated by single
 * spaces followed by `\n` to stdout (handle 1) and exits 0 via `host_exit`.
 */
export const PORTABLE_ECHO_ARM64: PortablePilotSpec = {
  name: "echo",
  allowedHostSlots: ["host_exit", "host_write"],
  hex: `
13 14 40 f9                    ; 00: ldr x19, [x0, #40]          ; scratch_ptr
14 04 40 f9                    ; 04: ldr x20, [x0, #8]           ; argc
15 08 40 f9                    ; 08: ldr x21, [x0, #16]          ; argv_ptr
01 04 80 52                    ; 0c: mov w1, #0x20               ; ' '
61 02 00 39                    ; 10: strb w1, [x19, #0]
41 01 80 52                    ; 14: mov w1, #0x0a               ; '\\n'
61 06 00 39                    ; 18: strb w1, [x19, #1]
36 00 80 d2                    ; 1c: mov x22, #1                 ; i = 1
; .arg_loop (0x20):
df 02 14 eb                    ; 20: cmp x22, x20
82 02 00 54                    ; 24: b.hs +0x50 -> 0x74 (.newline)
df 06 00 f1                    ; 28: cmp x22, #1
a9 00 00 54                    ; 2c: b.ls +0x14 -> 0x40 (.write_arg)
20 00 80 d2                    ; 30: mov x0, #1                  ; STDOUT
e1 03 13 aa                    ; 34: mov x1, x19                 ; " "
22 00 80 d2                    ; 38: mov x2, #1
e5 ff ff 97                    ; 3c: bl -0x30 (host_write; rel=-0x6c=-27)
; .write_arg (0x40):
b7 7a 76 f8                    ; 40: ldr x23, [x21, x22, lsl #3] ; argv[i]
18 00 80 d2                    ; 44: mov x24, #0                 ; len = 0
; .strlen_loop (0x48):
e1 6a 78 38                    ; 48: ldrb w1, [x23, x24]
61 00 00 34                    ; 4c: cbz w1, +0x0c -> 0x58 (.do_write)
18 07 00 91                    ; 50: add x24, x24, #1
fd ff ff 17                    ; 54: b -0x0c -> 0x48 (.strlen_loop)
; .do_write (0x58):
20 00 80 d2                    ; 58: mov x0, #1                  ; STDOUT
e1 03 17 aa                    ; 5c: mov x1, x23
e2 03 18 aa                    ; 60: mov x2, x24
db ff ff 97                    ; 64: bl -0x30 (host_write; rel=-0x94=-37)
d6 06 00 91                    ; 68: add x22, x22, #1
ed ff ff 17                    ; 6c: b -0x4c -> 0x20 (.arg_loop; rel=-19)
1f 20 03 d5                    ; 70: nop
; .newline (0x74):
20 00 80 d2                    ; 74: mov x0, #1                  ; STDOUT
61 06 00 91                    ; 78: add x1, x19, #1             ; "\\n"
22 00 80 d2                    ; 7c: mov x2, #1
d4 ff ff 97                    ; 80: bl -0x30 (host_write; rel=-0xb0=-44)
00 00 80 d2                    ; 84: mov x0, #0                  ; exit code 0
da ff ff 97                    ; 88: bl -0x10 (host_exit; rel=-0x98=-38)
`,
};

export function parseArm64PilotBytes(spec: PortablePilotSpec): number[] {
  const parsed = parseHexInput(spec.hex);
  if (!parsed.ok) {
    throw new Error(`portable AArch64 pilot '${spec.name}' hex parse error: ${parsed.error.message}`);
  }
  return parsed.bytes;
}
