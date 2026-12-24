// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#include "seal/keygenerator.h"
#include "seal/randomgen.h"
#include "seal/util/hash.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <numeric>
#include <set>
#include <sstream>
#include <thread>
#include "gtest/gtest.h"

using namespace seal;
using namespace std;

// Functions with the names used by the BLAKE2 and SHA-3 reference implementations. Microsoft SEAL bundles its own
// copies of these functions under other names, so these definitions must not affect it.
extern "C"
{
    int blake2b(void *, size_t, const void *, size_t, const void *, size_t)
    {
        return -1;
    }

    int blake2xb(void *, size_t, const void *, size_t, const void *, size_t)
    {
        return -1;
    }

    void shake256(uint8_t *out, size_t outlen, const uint8_t *, size_t)
    {
        memset(out, 0, outlen);
    }
}

namespace sealtest
{
    namespace
    {
        class SequentialRandomGenerator : public UniformRandomGenerator
        {
        public:
            SequentialRandomGenerator(const prng_seed_type &seed) : UniformRandomGenerator(seed)
            {}

            SequentialRandomGenerator() : UniformRandomGenerator({})
            {}

            ~SequentialRandomGenerator() override = default;

        protected:
            void refill_buffer() override
            {
                iota(reinterpret_cast<uint8_t *>(buffer_begin_), reinterpret_cast<uint8_t *>(buffer_end_), value);

                value = static_cast<uint8_t>(static_cast<size_t>(value) + buffer_size_);
            }

            SEAL_NODISCARD prng_type type() const noexcept override
            {
                return prng_type::unknown;
            }

        private:
            uint8_t value = 0;
        };

        class SequentialRandomGeneratorFactory : public UniformRandomGeneratorFactory
        {
        private:
            SEAL_NODISCARD auto create_impl(SEAL_MAYBE_UNUSED prng_seed_type seed)
                -> shared_ptr<UniformRandomGenerator> override
            {
                return make_shared<SequentialRandomGenerator>();
            }
        };
    } // namespace

    TEST(RandomGenerator, UniformRandomCreateDefault)
    {
        shared_ptr<UniformRandomGenerator> generator(UniformRandomGeneratorFactory::DefaultFactory()->create());
        ASSERT_TRUE(UniformRandomGeneratorFactory::DefaultFactory()->use_random_seed());

        bool lower_half = false;
        bool upper_half = false;
        bool even = false;
        bool odd = false;
        for (int i = 0; i < 20; ++i)
        {
            uint32_t value = generator->generate();
            if (value < UINT32_MAX / 2)
            {
                lower_half = true;
            }
            else
            {
                upper_half = true;
            }
            if ((value % 2) == 0)
            {
                even = true;
            }
            else
            {
                odd = true;
            }
        }
        ASSERT_TRUE(lower_half);
        ASSERT_TRUE(upper_half);
        ASSERT_TRUE(even);
        ASSERT_TRUE(odd);
    }

    TEST(RandomGenerator, RandomGeneratorFactorySeed)
    {
        shared_ptr<UniformRandomGeneratorFactory> factory(make_shared<Blake2xbPRNGFactory>());
        ASSERT_TRUE(factory->use_random_seed());

        factory = make_shared<Blake2xbPRNGFactory>(prng_seed_type{});
        ASSERT_FALSE(factory->use_random_seed());
        ASSERT_EQ(prng_seed_type{}, factory->default_seed());

        factory = make_shared<Blake2xbPRNGFactory>(prng_seed_type{ 1, 2, 3, 4, 5, 6, 7, 8 });
        ASSERT_FALSE(factory->use_random_seed());
        ASSERT_EQ(prng_seed_type({ 1, 2, 3, 4, 5, 6, 7, 8 }), factory->default_seed());

        factory = make_shared<Blake2xbPRNGFactory>();
        ASSERT_TRUE(factory->use_random_seed());
    }

    TEST(RandomGenerator, SequentialRandomGenerator)
    {
        unique_ptr<UniformRandomGenerator> sgen = make_unique<SequentialRandomGenerator>();
        array<uint8_t, 4096> value_list;
        iota(value_list.begin(), value_list.end(), 0);

        array<uint8_t, 4096> compare_list;
        sgen->generate(4096, reinterpret_cast<seal_byte *>(compare_list.data()));

        ASSERT_TRUE(equal(value_list.cbegin(), value_list.cend(), compare_list.cbegin()));
    }

    TEST(RandomGenerator, RandomUInt64)
    {
        set<uint64_t> values;
        size_t count = 100;
        for (size_t i = 0; i < count; i++)
        {
            values.emplace(random_uint64());
        }
        ASSERT_EQ(count, values.size());
    }

    TEST(RandomGenerator, SeededRNG)
    {
        auto generator1(UniformRandomGeneratorFactory::DefaultFactory()->create({}));

        array<uint32_t, 20> values1;
        generator1->generate(sizeof(values1), reinterpret_cast<seal_byte *>(values1.data()));

        auto generator2(UniformRandomGeneratorFactory::DefaultFactory()->create({ 1 }));
        array<uint32_t, 20> values2;
        generator2->generate(sizeof(values2), reinterpret_cast<seal_byte *>(values2.data()));

        auto generator3(UniformRandomGeneratorFactory::DefaultFactory()->create({ 1 }));
        array<uint32_t, 20> values3;
        generator3->generate(sizeof(values3), reinterpret_cast<seal_byte *>(values3.data()));

        for (size_t i = 0; i < values1.size(); i++)
        {
            ASSERT_NE(values1[i], values2[i]);
            ASSERT_EQ(values2[i], values3[i]);
        }

        uint32_t val1, val2, val3;
        val1 = generator1->generate();
        val2 = generator2->generate();
        val3 = generator3->generate();
        ASSERT_NE(val1, val2);
        ASSERT_EQ(val2, val3);
    }

    TEST(RandomGenerator, BundledHashFunctions)
    {
        // Known answers; the BLAKE2b and SHAKE256 values agree with Python's hashlib
        uint64_t input[3]{ 1, 2, 3 };
        util::HashFunction::hash_block_type hash;
        util::HashFunction::hash(input, 3, hash);
        ASSERT_TRUE(
            (hash == util::HashFunction::hash_block_type{
                         { 0xbf451474c8cd0943, 0xa84de584e3dbbcc9, 0x17b0c4df53f9009b, 0x6b73263461edcf63 } }));

        prng_seed_type seed{ 1, 2, 3, 4, 5, 6, 7, 8 };
        array<uint64_t, 2> values;
        Blake2xbPRNG blake2xb_prng(seed);
        blake2xb_prng.generate(sizeof(values), reinterpret_cast<seal_byte *>(values.data()));
        util::convert_little_endian(values.data(), values.size());
        ASSERT_EQ(values[0], uint64_t(0xd422ea4960718439));
        ASSERT_EQ(values[1], uint64_t(0x4c4c75b250de90f5));

        // The first output with a nonzero counter
        blake2xb_prng.refresh();
        ASSERT_EQ(blake2xb_prng.generate(), uint32_t(0x4a033a46));

        Shake256PRNG shake256_prng(seed);
        shake256_prng.generate(sizeof(values), reinterpret_cast<seal_byte *>(values.data()));
        util::convert_little_endian(values.data(), values.size());
        ASSERT_EQ(values[0], uint64_t(0xc4baafbd4eaf6924));
        ASSERT_EQ(values[1], uint64_t(0x1fc249f060cc053b));

        shake256_prng.refresh();
        ASSERT_EQ(shake256_prng.generate(), uint32_t(0xc3333c84));
    }

    TEST(RandomGenerator, RandomSeededRNG)
    {
        auto generator1(UniformRandomGeneratorFactory::DefaultFactory()->create());
        array<uint32_t, 20> values1;
        generator1->generate(sizeof(values1), reinterpret_cast<seal_byte *>(values1.data()));

        auto generator2(UniformRandomGeneratorFactory::DefaultFactory()->create());
        array<uint32_t, 20> values2;
        generator2->generate(sizeof(values2), reinterpret_cast<seal_byte *>(values2.data()));

        auto seed3 = generator2->seed();
        auto generator3(UniformRandomGeneratorFactory::DefaultFactory()->create(seed3));
        array<uint32_t, 20> values3;
        generator3->generate(sizeof(values3), reinterpret_cast<seal_byte *>(values3.data()));

        for (size_t i = 0; i < values1.size(); i++)
        {
            ASSERT_NE(values1[i], values2[i]);
            ASSERT_EQ(values2[i], values3[i]);
        }

        uint32_t val1, val2, val3;
        val1 = generator1->generate();
        val2 = generator2->generate();
        val3 = generator3->generate();
        ASSERT_NE(val1, val2);
        ASSERT_EQ(val2, val3);
    }

    TEST(RandomGenerator, MultiThreaded)
    {
        constexpr size_t thread_count = 2;
        constexpr size_t numbers_per_thread = 50;
        array<uint64_t, thread_count * numbers_per_thread> results;

        auto generator(UniformRandomGeneratorFactory::DefaultFactory()->create());

        vector<thread> th_vec;
        for (size_t i = 0; i < thread_count; i++)
        {
            auto th_func = [&, generator, i]() {
                generator->generate(
                    sizeof(uint64_t) * numbers_per_thread,
                    reinterpret_cast<seal_byte *>(results.data() + numbers_per_thread * i));
            };
            th_vec.emplace_back(th_func);
        }

        for (auto &th : th_vec)
        {
            th.join();
        }

        auto seed = generator->seed();
        auto generator2(UniformRandomGeneratorFactory::DefaultFactory()->create(seed));
        for (size_t i = 0; i < thread_count * numbers_per_thread; i++)
        {
            uint64_t value = 0;
            generator2->generate(sizeof(value), reinterpret_cast<seal_byte *>(&value));
            ASSERT_TRUE(find(results.begin(), results.end(), value) != results.end());
        }
    }

    TEST(RandomGenerator, UniformRandomGeneratorInfo)
    {
        UniformRandomGeneratorInfo info;
        ASSERT_EQ(prng_type::unknown, info.type());
        ASSERT_TRUE(info.has_valid_prng_type());
        prng_seed_type seed_arr = {};
        ASSERT_EQ(seed_arr, info.seed());

        seed_arr = { 1, 2, 3, 4, 5, 6, 7, 8 };
        {
            shared_ptr<UniformRandomGenerator> rg(make_unique<Blake2xbPRNG>(seed_arr));
            info = rg->info();

            ASSERT_EQ(prng_type::blake2xb, info.type());
            ASSERT_TRUE(info.has_valid_prng_type());
            ASSERT_EQ(seed_arr, info.seed());

            auto rg2 = info.make_prng();
            ASSERT_TRUE(rg2);
            for (int i = 0; i < 100; i++)
            {
                ASSERT_EQ(rg->generate(), rg2->generate());
            }
        }
        {
            shared_ptr<UniformRandomGenerator> rg(make_unique<Shake256PRNG>(seed_arr));
            info = rg->info();

            ASSERT_EQ(prng_type::shake256, info.type());
            ASSERT_TRUE(info.has_valid_prng_type());
            ASSERT_EQ(seed_arr, info.seed());

            auto rg2 = info.make_prng();
            ASSERT_TRUE(rg2);
            for (int i = 0; i < 100; i++)
            {
                ASSERT_EQ(rg->generate(), rg2->generate());
            }
        }
        {
            shared_ptr<UniformRandomGenerator> rg(make_unique<SequentialRandomGenerator>(seed_arr));
            info = rg->info();

            ASSERT_EQ(prng_type::unknown, info.type());
            ASSERT_TRUE(info.has_valid_prng_type());
            ASSERT_EQ(seed_arr, info.seed());

            auto rg2 = info.make_prng();
            ASSERT_FALSE(rg2);
        }
    }

    TEST(RandomGenerator, UniformRandomGeneratorInfoSaveLoad)
    {
        UniformRandomGeneratorInfo info, info2;
        stringstream ss;
        auto size = info.save(ss, compr_mode_type::none);
        ASSERT_EQ(size, info.save_size(compr_mode_type::none));
        info2.load(ss);
        ASSERT_TRUE(info == info2);

        prng_seed_type seed_arr = { 1, 2, 3, 4, 5, 6, 7, 8 };
        {
            shared_ptr<UniformRandomGenerator> rg(make_unique<Blake2xbPRNG>(seed_arr));
            info = rg->info();
            info.save(ss);
            info2.load(ss);
            ASSERT_TRUE(info == info2);
        }
        {
            shared_ptr<UniformRandomGenerator> rg(make_unique<Shake256PRNG>(seed_arr));
            info = rg->info();
            info.save(ss);
            info2.load(ss);
            ASSERT_TRUE(info == info2);
        }
    }
} // namespace sealtest
