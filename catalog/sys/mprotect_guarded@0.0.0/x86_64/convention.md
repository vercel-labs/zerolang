# sys/mprotect_guarded@0.0.0 convention

SysV x86-64 arguments `(rdi=addr, rsi=length, rdx=prot)`. Returns 0 or negative errno in `rax`.
