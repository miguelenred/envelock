# BLAKE3 (C implementation)

The official C implementation of BLAKE3 from
[github.com/BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3), tag `1.8.8`
(commit `282d06646f0f47d90091e3413d0be2ba5bee3b1e`), directory `c/`. The loader uses it to
key its per-worker verification caches on CPUs without SHA instructions
(`envelock.cache_digest`, see `extension/envelock_crypto.c`).

The files are **unmodified**. They are compiled through the `extension/envelock_blake3*.c`
units, which include `extension/envelock_blake3.h` first. That header keeps every BLAKE3
symbol out of the module's exports and leaves out the AVX-512 code path (see the header
for why). Compiled this way, the output was checked against the official Python bindings
(`blake3` 1.0.10) on 13 input sizes, from 0 bytes to 200 KB, with each code path forced
in turn: portable, SSE2, SSE4.1 and AVX2. The check used GCC 8 and Clang 22.

| File | Git blob SHA-1 (as upstream) | Bytes |
|---|---|---|
| `blake3.c` | `00f91f444922df7c8e7b5ff69343852cbbf4c613` | 28945 |
| `blake3.h` | `d24830f57c3a222beeff18cd00d41124a9af7a1d` | 2923 |
| `blake3_impl.h` | `88e71e41e90f3f3cca4d39f19d50e74325fb5ce2` | 12054 |
| `blake3_dispatch.c` | `14dfbbe0c8f385296adf691643481b87e8768522` | 9189 |
| `blake3_portable.c` | `062dd1b47fb6424f4d3db4c6edd2f90efcb92973` | 5889 |
| `blake3_sse2.c` | `691e1c6806cce42be54c0e4c03b79c25797550c5` | 21005 |
| `blake3_sse41.c` | `4653a856fe6c44de291387cdd24ecd76fec1a0ae` | 20813 |
| `blake3_avx2.c` | `381e7c422f33c75c3a8aeb06e4e2e7e6be56e396` | 12452 |
| `blake3_neon.c` | `794ea80f4715c63aa5d8593ad2cf21fe427089a9` | 13892 |
| `LICENSE_A2` | `d512ca94d0ca6bf6a7272b16c83f51b7045902ca` | 11361 |
| `LICENSE_CC0` | `0e259d42c996742e9e3cba14c677129b2c1b6311` | 7048 |

To check them, compare each file with `git hash-object <file>` against the table, or with the
same path in a clone of the upstream tag.

These upstream files are not vendored:
- `blake3_avx512.c`, because the AVX-512 path is disabled;
- the assembly files, because the intrinsics versions are used on every platform;
- the TBB and CMake files, and the tests.

**License.** BLAKE3 is released into the public domain with CC0 1.0. Alternatively, it is
licensed under the Apache License 2.0, or under the Apache License 2.0 with LLVM exceptions.
`LICENSE_CC0` and `LICENSE_A2` are the upstream texts of the first two.
