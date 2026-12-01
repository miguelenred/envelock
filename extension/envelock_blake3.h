/*
  +----------------------------------------------------------------------+
  | Envelock — PHP source protection.                                    |
  | Apache License 2.0 (see LICENSE).                                    |
  +----------------------------------------------------------------------+
*/

/* BLAKE3, the key of the per-worker verification caches on a CPU without SHA instructions
 * (envelock_cache_digest). The code is the official C implementation, unmodified, in
 * third_party/blake3/ (tag 1.8.8, CC0-1.0 OR Apache-2.0; see its README.md). It is compiled
 * through the envelock_blake3*.c files, each of which includes THIS header first, so every build
 * (config.m4, config.w32, the Wine build, CMake) compiles it the same way with no flag to forget:
 *
 *  - Nothing exported. The upstream header marks its API visibility("default") on GCC and Clang,
 *    which would export blake3_* from envelock.so past -fvisibility=hidden: another module's BLAKE3
 *    could then bind to ours, or ours to theirs. Empty BLAKE3_API/BLAKE3_PRIVATE leave every symbol
 *    to the module's hidden default.
 *  - No AVX-512 path. The release toolchain (AlmaLinux 8, binutils 2.30) cannot assemble it and no
 *    machine of ours can run it to test it. AVX2 already carries the gain (a 20 KB file in 8 us,
 *    against 25 us for BLAKE2b and 41-59 us for SHA-256 without SHA instructions, Core i3-9100).
 *    blake3_avx512.c is not vendored, so a build that dropped this define fails to link instead
 *    of silently differing. */
#ifndef ENVELOCK_BLAKE3_H
#define ENVELOCK_BLAKE3_H

#define BLAKE3_API
#define BLAKE3_PRIVATE
#ifndef BLAKE3_NO_AVX512
# define BLAKE3_NO_AVX512 1
#endif

#include "third_party/blake3/blake3.h"

/* The x86 SIMD units (envelock_blake3_sse2/sse41/avx2.c) are compiled for their instruction set
 * with a pragma instead of a per-file -msse4.1/-mavx2: one source list then serves every build
 * system. The runtime dispatcher (blake3_dispatch.c) calls them only on a CPU that has it. */
#if ((defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)) || defined(__i386__) || defined(_M_IX86)
# define ENVELOCK_BLAKE3_X86 1
#endif

#endif
