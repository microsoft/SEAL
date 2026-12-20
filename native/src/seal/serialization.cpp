// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#include "seal/dynarray.h"
#include "seal/memorymanager.h"
#include "seal/serialization.h"
#include "seal/util/bitpack.h"
#include "seal/util/common.h"
#include "seal/util/streambuf.h"
#include "seal/util/ztools.h"
#include <algorithm>
#include <stdexcept>
#include <typeinfo>
#include <utility>

using namespace std;
using namespace seal::util;

namespace seal
{
    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr compr_mode_type Serialization::compr_mode_default;

    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr uint16_t Serialization::seal_magic;

    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr uint8_t Serialization::seal_header_size;

    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr uint8_t Serialization::format_version_major;

    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr uint8_t Serialization::format_version_minor;

    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr uint8_t Serialization::format_version_minor_ntt_ciphertext;

    // Required for C++14 compliance: static constexpr member variables are not necessarily inlined so need to ensure
    // symbol is created.
    SEAL_CONSTEXPR_MEMBER_DEF constexpr uint8_t Serialization::format_version_minor_bitpack;

    namespace
    {
        // Values of compr_mode_type::zlib and compr_mode_type::zstd, which exist only if the library is enabled
#ifndef SEAL_USE_ZLIB
        constexpr uint8_t compr_mode_zlib_value = 1;
#endif
#ifndef SEAL_USE_ZSTD
        constexpr uint8_t compr_mode_zstd_value = 2;
#endif

        [[noreturn]] void expressive_rethrow_on_ios_base_failure(const ostream &stream)
        {
            if (!stream.rdbuf())
            {
                throw runtime_error("I/O error: output stream has no associated buffer");
            }

            // Use RTTI to determine if this is an ArrayPutBuffer
            auto &rdbuf_ref = *stream.rdbuf();
            if (typeid(rdbuf_ref).hash_code() == typeid(ArrayPutBuffer).hash_code())
            {
                auto buffer = reinterpret_cast<ArrayPutBuffer *>(stream.rdbuf());

                // Determine if write overflow occurred
                if (buffer->at_end())
                {
                    // Return a more expressive error
                    throw runtime_error("I/O error: insufficient output buffer");
                }
            }

            // Generic message
            throw runtime_error("I/O error");
        }

        [[noreturn]] void expressive_rethrow_on_ios_base_failure(const istream &stream)
        {
            if (!stream.rdbuf())
            {
                throw runtime_error("I/O error: input stream has no associated buffer");
            }

            // Use RTTI to determine if this is an ArrayGetBuffer
            if (stream.eof())
            {
                auto &rdbuf_ref = *stream.rdbuf();
                if (typeid(rdbuf_ref).hash_code() == typeid(ArrayGetBuffer).hash_code())
                {
                    // Report buffer underflow
                    throw runtime_error("I/O error: input buffer ended unexpectedly");
                }
                else
                {
                    // Report generic underflow
                    throw runtime_error("I/O error: input stream ended unexpectedly");
                }
            }

            // Generic message
            throw runtime_error("I/O error");
        }

        // When loading with bounded expansion, decompression fails once its output exceeds
        // bounded_expansion_free_bytes plus bounded_expansion_ratio times the compressed input consumed. Data loaded
        // this way, such as key-switching keys, consists of uniformly random residues modulo primes that are 1 modulo
        // 2n, so at least 5, and cannot compress by more than about 64 / log2(5), i.e., 28:1. The free bytes cover the
        // empty slots of Galois keys, 8 bytes per slot and so at most 1 MiB.
        constexpr uint64_t bounded_expansion_free_bytes = uint64_t(4) << 20;

        constexpr uint64_t bounded_expansion_ratio = 64;

        // Nonzero while loading the members of data loaded with bounded expansion. Objects nested in such data must
        // not be compressed, so that the bound applies to all of the data; Microsoft SEAL never compresses nested
        // objects.
        thread_local size_t bounded_expansion_depth = 0;

        class BoundedExpansionScope
        {
        public:
            explicit BoundedExpansionScope(bool active) noexcept : active_(active)
            {
                if (active_)
                {
                    bounded_expansion_depth++;
                }
            }

            ~BoundedExpansionScope()
            {
                if (active_)
                {
                    bounded_expansion_depth--;
                }
            }

            BoundedExpansionScope(const BoundedExpansionScope &copy) = delete;

            BoundedExpansionScope &operator=(const BoundedExpansionScope &assign) = delete;

        private:
            bool active_;
        };
    } // namespace

    size_t Serialization::ComprSizeEstimate(size_t in_size, compr_mode_type compr_mode)
    {
        if (!IsSupportedComprMode(compr_mode))
        {
            throw invalid_argument("unsupported compression mode");
        }

        switch (compr_mode)
        {
#ifdef SEAL_USE_ZSTD
        case compr_mode_type::zstd:
            return ztools::zstd_deflate_size_bound(in_size);
#endif
#ifdef SEAL_USE_ZLIB
        case compr_mode_type::zlib:
            return ztools::zlib_deflate_size_bound(in_size);
#endif
        case compr_mode_type::bitpack:
            return bitpack::bitpack_size_bound(in_size);

        case compr_mode_type::none:
            // No compression
            return in_size;

        default:
            throw invalid_argument("unsupported compression mode");
        }
    }

    streamoff Serialization::SaveHeader(const SEALHeader &header, ostream &stream)
    {
        auto old_except_mask = stream.exceptions();
        try
        {
            // Throw exceptions on ios_base::badbit and ios_base::failbit
            stream.exceptions(ios_base::badbit | ios_base::failbit);

            // The multi-byte fields of the header are saved in little-endian byte order
            SEALHeader header_le(header);
            header_le.magic = to_little_endian(header.magic);
            header_le.reserved = to_little_endian(header.reserved);
            header_le.size = to_little_endian(header.size);
            stream.write(reinterpret_cast<const char *>(&header_le), sizeof(SEALHeader));
        }
        catch (const ios_base::failure &)
        {
            stream.exceptions(old_except_mask);
            expressive_rethrow_on_ios_base_failure(stream);
        }
        catch (...)
        {
            stream.exceptions(old_except_mask);
            throw;
        }
        stream.exceptions(old_except_mask);

        // Return the size of the SEALHeader
        return static_cast<streamoff>(sizeof(SEALHeader));
    }

    streamoff Serialization::LoadHeader(istream &stream, SEALHeader &header, bool try_upgrade_if_invalid)
    {
        auto old_except_mask = stream.exceptions();
        try
        {
            // Throw exceptions on ios_base::badbit and ios_base::failbit
            stream.exceptions(ios_base::badbit | ios_base::failbit);

            stream.read(reinterpret_cast<char *>(&header), sizeof(SEALHeader));

            // The multi-byte fields of the header are saved in little-endian byte order
            SEALHeader header_le(header);
            header.magic = from_little_endian(header.magic);
            header.reserved = from_little_endian(header.reserved);
            header.size = from_little_endian(header.size);

            // If header is invalid this may be an older header and we can try to automatically upgrade it
            if (try_upgrade_if_invalid && !IsValidHeader(header))
            {
                // Try interpret the data as a Microsoft SEAL 3.4 header
                legacy_headers::SEALHeader_3_4 header_3_4(header_le);
                header_3_4.magic = from_little_endian(header_3_4.magic);
                header_3_4.size = from_little_endian(header_3_4.size);

                SEALHeader new_header;
                new_header.version_major = 3;
                new_header.version_minor = 4;

                // Copy over the fields; of course the result may not be valid depending on whether the input was a
                // valid version 3.4 header
                new_header.compr_mode = header_3_4.compr_mode;
                new_header.size = header_3_4.size;

                // Now validate the new header and discard if still not valid; something else is probably wrong. A
                // Microsoft SEAL 3.4 header starts with the magic number followed by a zero byte.
                if (header_3_4.magic == seal_magic && header_3_4.zero_byte == 0x00 && IsValidHeader(new_header))
                {
                    header = new_header;
                }
            }
        }
        catch (const ios_base::failure &)
        {
            stream.exceptions(old_except_mask);
            expressive_rethrow_on_ios_base_failure(stream);
        }
        catch (...)
        {
            stream.exceptions(old_except_mask);
            throw;
        }
        stream.exceptions(old_except_mask);

        // Return the size of the SEALHeader
        return static_cast<streamoff>(sizeof(SEALHeader));
    }

    streamoff Serialization::SaveHeader(const SEALHeader &header, seal_byte *out, size_t size)
    {
        if (!out)
        {
            throw invalid_argument("out cannot be null");
        }
        if (size < sizeof(SEALHeader))
        {
            throw invalid_argument("insufficient size");
        }
        if (!fits_in<streamsize>(size))
        {
            throw invalid_argument("size is too large");
        }
        ArrayPutBuffer apbuf(reinterpret_cast<char *>(out), static_cast<streamsize>(size));
        ostream stream(&apbuf);
        return SaveHeader(header, stream);
    }

    streamoff Serialization::LoadHeader(
        const seal_byte *in, size_t size, SEALHeader &header, bool try_upgrade_if_invalid)
    {
        if (!in)
        {
            throw invalid_argument("in cannot be null");
        }
        if (size < sizeof(SEALHeader))
        {
            throw invalid_argument("insufficient size");
        }
        if (!fits_in<streamsize>(size))
        {
            throw invalid_argument("size is too large");
        }
        ArrayGetBuffer agbuf(reinterpret_cast<const char *>(in), static_cast<streamsize>(size));
        istream stream(&agbuf);
        return LoadHeader(stream, header, try_upgrade_if_invalid);
    }

    streamoff Serialization::Save(
        function<void(ostream &)> save_members, streamoff raw_size, ostream &stream, compr_mode_type compr_mode,
        SEAL_MAYBE_UNUSED bool clear_buffers, uint8_t version_minor)
    {
        if (!save_members)
        {
            throw invalid_argument("save_members is invalid");
        }
        if (raw_size < static_cast<streamoff>(sizeof(SEALHeader)))
        {
            throw invalid_argument("raw_size is too small");
        }
        if (!IsSupportedComprMode(compr_mode))
        {
            throw invalid_argument("unsupported compression mode");
        }
        if (version_minor > SEAL_VERSION_MINOR)
        {
            throw invalid_argument("version_minor is invalid");
        }

        streamoff out_size = 0;

        auto old_except_mask = stream.exceptions();
        try
        {
            // Throw exceptions on ios_base::badbit and ios_base::failbit
            stream.exceptions(ios_base::badbit | ios_base::failbit);

            // Save the starting position
            auto stream_start_pos = stream.tellp();

            // Create the header
            SEALHeader header;
            header.version_minor = version_minor;
            if (compr_mode == compr_mode_type::bitpack)
            {
                header.version_minor = max(header.version_minor, format_version_minor_bitpack);
            }

            switch (compr_mode)
            {
            case compr_mode_type::none:
                // We set the compression mode and size here, and save the header
                header.compr_mode = compr_mode;
                header.size = safe_cast<uint64_t>(raw_size);
                SaveHeader(header, stream);

                // Write rest of the data
                save_members(stream);
                break;
#ifdef SEAL_USE_ZLIB
            case compr_mode_type::zlib:
            {
                // First save_members to a temporary byte stream; set the size of the temporary stream to be right from
                // the start to avoid extra reallocs.
                SafeByteBuffer safe_buffer(
                    ztools::zlib_deflate_size_bound(raw_size - static_cast<streamoff>(sizeof(SEALHeader))),
                    clear_buffers);
                iostream temp_stream(&safe_buffer);
                temp_stream.exceptions(ios_base::badbit | ios_base::failbit);
                save_members(temp_stream);

                auto safe_pool(MemoryManager::GetPool(mm_prof_opt::mm_force_new, clear_buffers));

                // Create temporary aliasing DynArray to wrap safe_buffer
                DynArray<seal_byte> safe_buffer_array(
                    Pointer<seal_byte>::Aliasing(safe_buffer.data()), safe_buffer.size(),
                    static_cast<size_t>(temp_stream.tellp()), false, safe_pool);

                // After compression, write_header_deflate_buffer will write the final size to the given header and
                // write the header to stream, before writing the compressed output.
                ztools::zlib_write_header_deflate_buffer(
                    safe_buffer_array, reinterpret_cast<void *>(&header), stream, safe_pool);
                break;
            }
#endif
#ifdef SEAL_USE_ZSTD
            case compr_mode_type::zstd:
            {
                // First save_members to a temporary byte stream; set the size of the temporary stream to be right from
                // the start to avoid extra reallocs.
                SafeByteBuffer safe_buffer(
                    ztools::zstd_deflate_size_bound(raw_size - static_cast<streamoff>(sizeof(SEALHeader))),
                    clear_buffers);
                iostream temp_stream(&safe_buffer);
                temp_stream.exceptions(ios_base::badbit | ios_base::failbit);
                save_members(temp_stream);

                auto safe_pool(MemoryManager::GetPool(mm_prof_opt::mm_force_new, clear_buffers));

                // Create temporary aliasing DynArray to wrap safe_buffer
                DynArray<seal_byte> safe_buffer_array(
                    Pointer<seal_byte>::Aliasing(safe_buffer.data()), safe_buffer.size(),
                    static_cast<size_t>(temp_stream.tellp()), false, safe_pool);

                // After compression, write_header_deflate_buffer will write the final size to the given header and
                // write the header to stream, before writing the compressed output.
                ztools::zstd_write_header_deflate_buffer(
                    safe_buffer_array, reinterpret_cast<void *>(&header), stream, safe_pool);
                break;
            }
#endif
            case compr_mode_type::bitpack:
            {
                // First save_members to a temporary byte stream; set the size of the temporary stream to be right from
                // the start to avoid extra reallocs.
                SafeByteBuffer safe_buffer(
                    bitpack::bitpack_size_bound(raw_size - static_cast<streamoff>(sizeof(SEALHeader))), clear_buffers);
                iostream temp_stream(&safe_buffer);
                temp_stream.exceptions(ios_base::badbit | ios_base::failbit);
                save_members(temp_stream);

                auto safe_pool(MemoryManager::GetPool(mm_prof_opt::mm_force_new, clear_buffers));

                // Create temporary aliasing DynArray to wrap safe_buffer
                DynArray<seal_byte> safe_buffer_array(
                    Pointer<seal_byte>::Aliasing(safe_buffer.data()), safe_buffer.size(),
                    static_cast<size_t>(temp_stream.tellp()), false, safe_pool);

                // After bit-packing, write_header_pack_buffer will write the final size to the given header and
                // write the header to stream, before writing the bit-packed output.
                bitpack::bitpack_write_header_pack_buffer(
                    safe_buffer_array, reinterpret_cast<void *>(&header), stream, safe_pool);
                break;
            }
            default:
                throw invalid_argument("unsupported compression mode");
            }

            // Compute how many bytes were written
            auto stream_end_pos = stream.tellp();
            out_size = stream_end_pos - stream_start_pos;
        }
        catch (const ios_base::failure &)
        {
            stream.exceptions(old_except_mask);
            expressive_rethrow_on_ios_base_failure(stream);
        }
        catch (...)
        {
            stream.exceptions(old_except_mask);
            throw;
        }
        stream.exceptions(old_except_mask);

        return out_size;
    }

    streamoff Serialization::Load(
        function<void(istream &, SEALVersion)> load_members, istream &stream, bool clear_buffers)
    {
        return Load(std::move(load_members), stream, clear_buffers, false);
    }

    streamoff Serialization::Load(
        function<void(istream &, SEALVersion)> load_members, istream &stream, SEAL_MAYBE_UNUSED bool clear_buffers,
        bool bounded_expansion)
    {
        if (!load_members)
        {
            throw invalid_argument("load_members is invalid");
        }

        streamoff in_size = 0;
        SEALHeader header;

        auto old_except_mask = stream.exceptions();
        try
        {
            // Throw exceptions on ios_base::badbit and ios_base::failbit
            stream.exceptions(ios_base::badbit | ios_base::failbit);

            // Save the starting position
            auto stream_start_pos = stream.tellg();

            // First read the header
            LoadHeader(stream, header);
            if (!IsCompatibleVersion(header))
            {
                throw logic_error("incompatible version");
            }
#ifndef SEAL_USE_ZLIB
            if (static_cast<uint8_t>(header.compr_mode) == compr_mode_zlib_value)
            {
                throw logic_error("loaded data is compressed with ZLIB; build Microsoft SEAL with SEAL_USE_ZLIB=ON");
            }
#endif
#ifndef SEAL_USE_ZSTD
            if (static_cast<uint8_t>(header.compr_mode) == compr_mode_zstd_value)
            {
                throw logic_error(
                    "loaded data is compressed with Zstandard; build Microsoft SEAL with SEAL_USE_ZSTD=ON");
            }
#endif
            if (!IsValidHeader(header))
            {
                throw logic_error("loaded SEALHeader is invalid");
            }
            if (header.size < sizeof(SEALHeader))
            {
                // header.size counts the whole serialized object including the header, so it can never be
                // smaller than the header. Rejecting here also prevents header.size - sizeof(SEALHeader)
                // below from underflowing into a huge compressed-payload bound.
                throw logic_error("loaded SEALHeader is invalid");
            }
            if (bounded_expansion_depth && header.compr_mode != compr_mode_type::none)
            {
                // Objects nested in data loaded with bounded expansion must not be compressed
                throw logic_error("unexpected compressed data");
            }

            // Stays false unless the stream is seekable and header.size is confirmed to fit the available
            // input below. Stream positions (tellg) and header.size are only trusted to drive the
            // compr_mode::none size check and the trailing skip when this holds; on a non-seekable stream
            // neither is reliable, so both are gated off.
            bool size_verified = false;

            // Best-effort: reject headers whose advertised size exceeds the bytes actually available,
            // to prevent an attacker-sized allocation in the SafeByteBuffer below. We probe via the
            // streambuf directly because pubseekoff/pubseekpos report failure with pos_type(-1)
            // without mutating stream state, so non-seekable streams don't trip the failbit/badbit
            // exception mask set above. rdbuf() is not null-checked: if it were null, the preceding
            // LoadHeader call would already have thrown on the first read (a null rdbuf implies
            // badbit, which is in the exception mask).
            auto *sb = stream.rdbuf();
            const auto seek_fail = streambuf::pos_type(streambuf::off_type(-1));
            auto current_off = sb->pubseekoff(0, ios_base::cur, ios_base::in);
            if (current_off != seek_fail)
            {
                auto end_off = sb->pubseekoff(0, ios_base::end, ios_base::in);
                if (end_off != seek_fail)
                {
                    // Restore the read position via a relative seek from end. Using seekoff (rather
                    // than absolute seekpos) keeps the restore working on streambufs that implement
                    // only relative seeking. We are not aware of any standard or commonly used
                    // streambuf that supports the seekoff calls above but would fail this one. If
                    // even this fails, the stream is left at end and the subsequent read will
                    // surface that as a normal end-of-stream failure.
                    sb->pubseekoff(current_off - end_off, ios_base::end, ios_base::in);
                    if (header.size > safe_cast<uint64_t>(end_off - stream_start_pos))
                    {
                        throw invalid_argument("SEALHeader.size exceeds available input");
                    }

                    // Seekable stream with header.size confirmed to fit the available input: positions are
                    // meaningful and header.size is safe to use for framing below.
                    size_verified = true;
                }
            }

            // Read header version information so we can call, if necessary, the
            // correct variant of load_members.
            SEALVersion version{ header.version_major, header.version_minor, 0, 0 };

            // Objects nested in data loaded with bounded expansion must not be compressed
            BoundedExpansionScope bounded_expansion_scope(bounded_expansion);

            switch (header.compr_mode)
            {
            case compr_mode_type::none:
                // Read rest of the data
                load_members(stream, version);
                // The size cross-check relies on stream positions, so it only runs on seekable streams.
                if (size_verified && header.size != safe_cast<uint64_t>(stream.tellg() - stream_start_pos))
                {
                    throw logic_error("invalid data size");
                }
                break;
#ifdef SEAL_USE_ZLIB
            case compr_mode_type::zlib:
            {
                // header.size counts the whole object including the header, so the compressed payload is exactly
                // header.size - sizeof(SEALHeader). Computing it directly keeps it correct on non-seekable streams,
                // where tellg() returns -1 and cannot be used to measure the header.
                auto compr_size = header.size - static_cast<uint64_t>(sizeof(SEALHeader));

                auto safe_pool = MemoryManager::GetPool(mm_prof_opt::mm_force_new, clear_buffers);

                // Inflate on demand directly into the parser rather than decompressing the entire payload up front.
                // This bounds memory use during loading to what the parser actually reads, so a hostile stream cannot
                // inflate to an unbounded buffer (a decompression bomb).
                streamoff compressed_remaining = 0;
                {
                    auto inflate_buffer =
                        ztools::make_zlib_inflate_buffer(stream, safe_cast<streamoff>(compr_size), safe_pool);
                    if (bounded_expansion)
                    {
                        inflate_buffer->set_expansion_limit(bounded_expansion_free_bytes, bounded_expansion_ratio);
                    }
                    istream temp_stream(inflate_buffer.get());
                    temp_stream.exceptions(ios_base::badbit | ios_base::failbit);

                    load_members(temp_stream, version);

                    if (inflate_buffer->failed())
                    {
                        throw logic_error("stream decompression failed");
                    }

                    // Reads are capped at the compressed size, so a failed stream means the input ended early, even
                    // if the parser did not need the missing bytes (e.g., a trailing checksum).
                    if (stream.fail())
                    {
                        expressive_rethrow_on_ios_base_failure(stream);
                    }
                    compressed_remaining = inflate_buffer->remaining();
                }

                // The parser may not have pulled the whole compressed payload (e.g., a trailing checksum). On a
                // seekable stream, where header.size was confirmed to fit the available input, skip any remainder so
                // the stream ends exactly at stream_start_pos + header.size, keeping concatenated objects loadable.
                // On a non-seekable stream header.size is unverified, so skipping is gated off: an inflated
                // header.size must not drive stream.ignore() past the real data into an over-read or an indefinite
                // block.
                if (size_verified && compressed_remaining > 0)
                {
                    stream.ignore(compressed_remaining);
                }
                break;
            }
#endif
#ifdef SEAL_USE_ZSTD
            case compr_mode_type::zstd:
            {
                // header.size counts the whole object including the header, so the compressed payload is exactly
                // header.size - sizeof(SEALHeader). Computing it directly keeps it correct on non-seekable streams,
                // where tellg() returns -1 and cannot be used to measure the header.
                auto compr_size = header.size - static_cast<uint64_t>(sizeof(SEALHeader));

                auto safe_pool = MemoryManager::GetPool(mm_prof_opt::mm_force_new, clear_buffers);

                // Inflate on demand directly into the parser rather than decompressing the entire payload up front.
                // This bounds memory use during loading to what the parser actually reads, so a hostile stream cannot
                // inflate to an unbounded buffer (a decompression bomb).
                streamoff compressed_remaining = 0;
                {
                    auto inflate_buffer =
                        ztools::make_zstd_inflate_buffer(stream, safe_cast<streamoff>(compr_size), safe_pool);
                    if (bounded_expansion)
                    {
                        inflate_buffer->set_expansion_limit(bounded_expansion_free_bytes, bounded_expansion_ratio);
                    }
                    istream temp_stream(inflate_buffer.get());
                    temp_stream.exceptions(ios_base::badbit | ios_base::failbit);

                    load_members(temp_stream, version);

                    if (inflate_buffer->failed())
                    {
                        throw logic_error("stream decompression failed");
                    }

                    // Reads are capped at the compressed size, so a failed stream means the input ended early, even
                    // if the parser did not need the missing bytes (e.g., a trailing checksum).
                    if (stream.fail())
                    {
                        expressive_rethrow_on_ios_base_failure(stream);
                    }
                    compressed_remaining = inflate_buffer->remaining();
                }

                // The parser may not have pulled the whole compressed payload (e.g., a trailing checksum). On a
                // seekable stream, where header.size was confirmed to fit the available input, skip any remainder so
                // the stream ends exactly at stream_start_pos + header.size, keeping concatenated objects loadable.
                // On a non-seekable stream header.size is unverified, so skipping is gated off: an inflated
                // header.size must not drive stream.ignore() past the real data into an over-read or an indefinite
                // block.
                if (size_verified && compressed_remaining > 0)
                {
                    stream.ignore(compressed_remaining);
                }
                break;
            }
#endif
            case compr_mode_type::bitpack:
            {
                // header.size counts the whole object including the header, so the packed payload is exactly
                // header.size - sizeof(SEALHeader). Computing it directly keeps it correct on non-seekable streams,
                // where tellg() returns -1 and cannot be used to measure the header.
                auto packed_size = header.size - static_cast<uint64_t>(sizeof(SEALHeader));

                auto safe_pool = MemoryManager::GetPool(mm_prof_opt::mm_force_new, clear_buffers);

                // Unpack on demand directly into the parser rather than decoding the entire payload up front. This
                // bounds memory use during loading to what the parser actually reads, so a hostile size claim in the
                // packed data cannot drive an unbounded allocation.
                streamoff packed_remaining = 0;
                {
                    auto unpack_buffer =
                        bitpack::make_bitpack_unpack_buffer(stream, safe_cast<streamoff>(packed_size), safe_pool);
                    if (bounded_expansion)
                    {
                        unpack_buffer->set_expansion_limit(bounded_expansion_free_bytes, bounded_expansion_ratio);
                    }
                    istream temp_stream(unpack_buffer.get());
                    temp_stream.exceptions(ios_base::badbit | ios_base::failbit);

                    load_members(temp_stream, version);

                    if (unpack_buffer->failed())
                    {
                        throw logic_error("stream decompression failed");
                    }
                    packed_remaining = unpack_buffer->remaining();
                }

                // The parser may not have pulled the whole packed payload. On a seekable stream, where header.size
                // was confirmed to fit the available input, skip any remainder so the stream ends exactly at
                // stream_start_pos + header.size, keeping concatenated objects loadable. On a non-seekable stream
                // header.size is unverified, so skipping is gated off: an inflated header.size must not drive
                // stream.ignore() past the real data into an over-read or an indefinite block.
                if (size_verified && packed_remaining > 0)
                {
                    stream.ignore(packed_remaining);
                }
                break;
            }
            default:
                throw invalid_argument("unsupported compression mode");
            }

            in_size = safe_cast<streamoff>(header.size);
        }
        catch (const ios_base::failure &)
        {
            stream.exceptions(old_except_mask);
            expressive_rethrow_on_ios_base_failure(stream);
        }
        catch (...)
        {
            stream.exceptions(old_except_mask);
            throw;
        }
        stream.exceptions(old_except_mask);

        return in_size;
    }

    streamoff Serialization::Save(
        function<void(ostream &)> save_members, streamoff raw_size, seal_byte *out, size_t size,
        compr_mode_type compr_mode, bool clear_buffers, uint8_t version_minor)
    {
        if (!out)
        {
            throw invalid_argument("out cannot be null");
        }
        if (size < sizeof(SEALHeader))
        {
            throw invalid_argument("insufficient size");
        }
        if (!fits_in<streamsize>(size))
        {
            throw invalid_argument("size is too large");
        }
        ArrayPutBuffer apbuf(reinterpret_cast<char *>(out), static_cast<streamsize>(size));
        ostream stream(&apbuf);
        return Save(save_members, raw_size, stream, compr_mode, clear_buffers, version_minor);
    }

    streamoff Serialization::Load(
        function<void(istream &, SEALVersion)> load_members, const seal_byte *in, size_t size, bool clear_buffers)
    {
        return Load(std::move(load_members), in, size, clear_buffers, false);
    }

    streamoff Serialization::Load(
        function<void(istream &, SEALVersion)> load_members, const seal_byte *in, size_t size, bool clear_buffers,
        bool bounded_expansion)
    {
        if (!in)
        {
            throw invalid_argument("in cannot be null");
        }
        if (size < sizeof(SEALHeader))
        {
            throw invalid_argument("insufficient size");
        }
        if (!fits_in<streamsize>(size))
        {
            throw invalid_argument("size is too large");
        }
        ArrayGetBuffer agbuf(reinterpret_cast<const char *>(in), static_cast<streamsize>(size));
        istream stream(&agbuf);
        return Load(std::move(load_members), stream, clear_buffers, bounded_expansion);
    }
} // namespace seal
