/*
 * Architecture dispatch header for guest-exec (Linux only).
 *
 * Every target-dependent constant, entry stub, register-file mapping, trap check, and
 * hardware debug register routine lives behind this header so guest-exec.c stays
 * architecture-neutral.
 */
#ifndef ZEROLANG_GUEST_ARCH_H
#define ZEROLANG_GUEST_ARCH_H

#if defined(__x86_64__)
#include "guest-arch-x64.h"
#elif defined(__aarch64__)
#include "guest-arch-arm64.h"
#else
#error "guest-exec supports Linux x86_64 and aarch64 only in this build"
#endif

#endif /* ZEROLANG_GUEST_ARCH_H */
