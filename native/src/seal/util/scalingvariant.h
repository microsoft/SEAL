// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#pragma once

#include "seal/context.h"
#include "seal/memorymanager.h"
#include "seal/plaintext.h"
#include "seal/util/iterator.h"
#include <cstdint>

namespace seal
{
    namespace util
    {
        void add_plain_without_scaling_variant(
            const Plaintext &plain, const SEALContext::ContextData &context_data, RNSIter destination);

        void sub_plain_without_scaling_variant(
            const Plaintext &plain, const SEALContext::ContextData &context_data, RNSIter destination);

        void multiply_add_plain_with_scaling_variant(
            const Plaintext &plain, const SEALContext::ContextData &context_data, RNSIter destination);

        void multiply_sub_plain_with_scaling_variant(
            const Plaintext &plain, const SEALContext::ContextData &context_data, RNSIter destination);

        /**
        Writes coeff_count plaintext coefficients to destination, reduced modulo each prime in the coefficient modulus.
        Coefficients that are at least plain_upper_half_threshold represent negative numbers. The destination can begin
        at the plaintext coefficients themselves.
        */
        void lift_plain(
            ConstCoeffIter plain, std::size_t coeff_count, const SEALContext::ContextData &context_data,
            RNSIter destination);
    } // namespace util
} // namespace seal
