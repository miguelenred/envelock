/*
  +----------------------------------------------------------------------+
  | Envelock — PHP source protection.                                    |
  | Apache License 2.0 (see LICENSE).                                    |
  +----------------------------------------------------------------------+
*/

/* BLAKE3 upstream blake3_neon.c, the NEON unit (ARM64, where NEON is part of the base instruction
 * set: no flag needed). Compiled only where upstream itself enables NEON (blake3_impl.h:
 * little-endian AArch64); empty on any other architecture. */
#include "envelock_blake3.h"
#include "third_party/blake3/blake3_impl.h"
#if BLAKE3_USE_NEON == 1
# include "third_party/blake3/blake3_neon.c"
#else
typedef int envelock_blake3_neon_unused;   /* ISO C: a translation unit is never empty */
#endif
