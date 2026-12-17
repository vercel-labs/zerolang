// docs/content/docs/examples.mdx, checked with zero verify-leaf.
export const sum = [
  ["31 c0", "xor eax, eax", "Start the sum at zero"],
  ["48 85 f6", "test rsi, rsi", "Check the input length"],
  ["74 11", "jz 0018", "Return if empty"],
  ["31 d2", "xor edx, edx", "Start at the first byte"],
  ["0f b6 0c 17", "movzx ecx, byte [rdi+rdx]", "Read one unsigned byte"],
  ["48 01 c8", "add rax, rcx", "Add it to the sum"],
  ["48 ff c2", "inc rdx", "Advance one byte"],
  ["48 39 f2", "cmp rdx, rsi", "Compare index and length"],
  ["72 f1", "jb 0009", "Repeat while index < length"],
  ["c3", "ret", "Return the sum"],
] as const;
export const bytes = sum.flatMap(([hex]) => hex.split(" "));
export const offset = (i: number) =>
  sum.slice(0, i).flatMap(([hex]) => hex.split(" ")).length;
export const address = (n: number) => n.toString(16).padStart(4, "0");
