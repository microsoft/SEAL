// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#pragma once

#include <stddef.h>
#include <stdint.h>

// Microsoft SEAL prefixes the functions it compiles with seal_, so that they do not collide with other SHA-3
// implementations in the same program. The macros are function-like, so they rename declarations, definitions, and
// calls, but not other uses of these names, such as seal::prng_type::shake256.
#define shake128_init(...) seal_shake128_init(__VA_ARGS__)
#define shake128_absorb(...) seal_shake128_absorb(__VA_ARGS__)
#define shake128_finalize(...) seal_shake128_finalize(__VA_ARGS__)
#define shake128_squeeze(...) seal_shake128_squeeze(__VA_ARGS__)
#define shake128_absorb_once(...) seal_shake128_absorb_once(__VA_ARGS__)
#define shake128_squeezeblocks(...) seal_shake128_squeezeblocks(__VA_ARGS__)
#define shake256_init(...) seal_shake256_init(__VA_ARGS__)
#define shake256_absorb(...) seal_shake256_absorb(__VA_ARGS__)
#define shake256_finalize(...) seal_shake256_finalize(__VA_ARGS__)
#define shake256_squeeze(...) seal_shake256_squeeze(__VA_ARGS__)
#define shake256_absorb_once(...) seal_shake256_absorb_once(__VA_ARGS__)
#define shake256_squeezeblocks(...) seal_shake256_squeezeblocks(__VA_ARGS__)
#define shake128(...) seal_shake128(__VA_ARGS__)
#define shake256(...) seal_shake256(__VA_ARGS__)
#define sha3_256(...) seal_sha3_256(__VA_ARGS__)
#define sha3_512(...) seal_sha3_512(__VA_ARGS__)

#if defined(__cplusplus)
extern "C"
{
#endif

    void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#if defined(__cplusplus)
}
#endif
