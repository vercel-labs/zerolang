# sys/mmap_guarded@0.0.0 convention

SysV x86-64 arguments `(rdi=addr, rsi=length, rdx=prot, rcx=flags, r8=fd, r9=offset)`. Returns mapped address or negative errno in `rax`.
