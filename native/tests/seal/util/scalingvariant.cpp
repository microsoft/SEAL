// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#include "seal/context.h"
#include "seal/encryptionparams.h"
#include "seal/modulus.h"
#include "seal/util/iterator.h"
#include "seal/util/scalingvariant.h"
#include <cstddef>
#include <cstdint>
#include <vector>
#include "gtest/gtest.h"

using namespace seal;
using namespace seal::util;
using namespace std;

namespace sealtest
{
    namespace util
    {
        TEST(ScalingVariantTest, LiftPlain)
        {
            for (scheme_type scheme : { scheme_type::bfv, scheme_type::bgv, scheme_type::ckks })
            {
                // In BFV and BGV, only the first level has a prime smaller than the plain modulus
                const size_t n = 64;
                EncryptionParameters parms(scheme);
                parms.set_poly_modulus_degree(n);
                parms.set_coeff_modulus(CoeffModulus::Create(n, { 60, 60, 25, 60 }));
                if (scheme != scheme_type::ckks)
                {
                    parms.set_plain_modulus(PlainModulus::Batching(n, 30));
                }
                SEALContext context(parms, true, sec_level_type::none);
                ASSERT_TRUE(context.parameters_set());

                // Coefficients are modulo t, or modulo 2^64 in CKKS, where t is zero
                const uint64_t t = parms.plain_modulus().value();
                const uint64_t threshold = t ? (t + 1) / 2 : uint64_t(1) << 63;

                for (auto context_data = context.first_context_data(); context_data;
                     context_data = context_data->next_context_data())
                {
                    auto &coeff_modulus = context_data->parms().coeff_modulus();

                    vector<uint64_t> coeffs{ 0, 1, threshold - 1, threshold, threshold + 1, t - 1 };
                    for (auto &modulus : coeff_modulus)
                    {
                        const uint64_t q = modulus.value();
                        for (uint64_t coeff : { q - 1, q, q + 1, t - q - 1, t - q, t - q + 1 })
                        {
                            if (coeff <= t - 1)
                            {
                                coeffs.push_back(coeff);
                            }
                        }
                    }

                    vector<uint64_t> result(n * coeff_modulus.size());
                    lift_plain(coeffs.data(), coeffs.size(), *context_data, RNSIter(result.data(), n));
                    for (size_t i = 0; i < coeff_modulus.size(); i++)
                    {
                        const uint64_t q = coeff_modulus[i].value();
                        for (size_t j = 0; j < coeffs.size(); j++)
                        {
                            const uint64_t expected =
                                coeffs[j] < threshold ? coeffs[j] % q : (q - (t - coeffs[j]) % q) % q;
                            ASSERT_EQ(expected, result[i * n + j]) << "coefficient " << coeffs[j] << ", modulus " << q;
                        }
                    }

                    // In place
                    vector<uint64_t> in_place(coeffs);
                    in_place.resize(result.size());
                    lift_plain(in_place.data(), coeffs.size(), *context_data, RNSIter(in_place.data(), n));
                    ASSERT_EQ(result, in_place);
                }
            }
        }
    } // namespace util
} // namespace sealtest
