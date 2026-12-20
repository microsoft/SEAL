// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#include "seal/util/blake2.h"
#include "seal/util/hash.h"
#include <stdexcept>

using namespace std;

namespace seal
{
    namespace util
    {
        // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to
        // ensure symbol is created.
        SEAL_CONSTEXPR_MEMBER_DEF constexpr size_t HashFunction::hash_block_uint64_count;

        // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to
        // ensure symbol is created.
        SEAL_CONSTEXPR_MEMBER_DEF constexpr size_t HashFunction::hash_block_byte_count;

        // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to
        // ensure symbol is created.
        SEAL_CONSTEXPR_MEMBER_DEF constexpr HashFunction::hash_block_type HashFunction::hash_zero_block;

        void HashFunction::hash(const uint64_t *input, size_t uint64_count, hash_block_type &destination)
        {
            // The input is hashed, and the hash is returned, in little-endian byte order
#ifdef SEAL_BIG_ENDIAN
            blake2b_state state;
            bool failed = blake2b_init(&state, hash_block_byte_count) != 0;
            for (size_t i = 0; !failed && i < uint64_count; i++)
            {
                uint64_t input_le = to_little_endian(input[i]);
                failed = blake2b_update(&state, &input_le, bytes_per_uint64) != 0;
            }
            if (failed || blake2b_final(&state, &destination, hash_block_byte_count) != 0)
#else
            if (blake2b(&destination, hash_block_byte_count, input, uint64_count * bytes_per_uint64, nullptr, 0) != 0)
#endif
            {
                throw runtime_error("blake2b failed");
            }
            convert_little_endian(destination.data(), destination.size());
        }
    } // namespace util
} // namespace seal
