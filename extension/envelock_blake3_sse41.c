/*
  +----------------------------------------------------------------------+
  | Envelock — PHP source protection.                                    |
  | Apache License 2.0 (see LICENSE).                                    |
  +----------------------------------------------------------------------+
*/

/* BLAKE3 upstream blake3_sse41.c, the SSE4.1 unit, compiled for SSE4.1 (see envelock_blake3.h).
 * The system headers come before the target pragma, so it covers BLAKE3's own declarations and
 * functions only (blake3_impl.h is included inside it: its prototypes and their definitions
 * here carry the same target). On any other architecture the unit is empty. */
#include "envelock_blake3.h"
#ifdef ENVELOCK_BLAKE3_X86
# include <assert.h>
# include <stdbool.h>
# include <stddef.h>
# include <stdint.h>
# include <string.h>
# include <immintrin.h>
# if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("sse4.1"))), apply_to = function)
# elif defined(__GNUC__)
#  pragma GCC push_options
#  pragma GCC target("sse4.1")
# endif
# include "third_party/blake3/blake3_sse41.c"
# if defined(__clang__)
#  pragma clang attribute pop
# elif defined(__GNUC__)
#  pragma GCC pop_options
# endif
#else
typedef int envelock_blake3_sse41_unused;   /* ISO C: a translation unit is never empty */
#endif
