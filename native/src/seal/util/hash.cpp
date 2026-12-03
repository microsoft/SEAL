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
            if (blake2b(&destination, hash_block_byte_count, input, uint64_count * bytes_per_uint64, nullptr, 0) != 0)
            {
                throw runtime_error("blake2b failed");
            }
        }
    } // namespace util
} // namespace seal
