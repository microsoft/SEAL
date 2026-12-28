# List of Changes

## Version 4.8.0

### Breaking Changes

- The default compression mode is now bit-packing (`compr_mode_type::bitpack`, `ComprModeType.BitPack` in .NET), which requires no external library. For ciphertexts and keys its output is essentially as small as possible, and it is faster than ZLIB and Zstandard. Microsoft SEAL 4.5 and earlier cannot load data saved with it.
- The CMake options `SEAL_USE_ZLIB` and `SEAL_USE_ZSTD` now default to `OFF`. They are needed to use `compr_mode_type::zlib` and `compr_mode_type::zstd`, and to load data compressed with ZLIB or Zstandard, such as data that Microsoft SEAL 4.7 or earlier saved with its default settings. Without them, loading such data throws `std::logic_error` with a message that names the option. The Android Studio project, `cmake/ios_xcframework.cmake`, and the instructions in `dotnet/nuget/NUGET.md` enable both.
- The bundled BLAKE2 and SHA-3 functions now have the prefix `seal_`, such as `seal_blake2b` and `seal_shake256`, so that they no longer conflict with other implementations of these functions in the same program. Their headers `blake2.h`, `blake2-impl.h`, and `fips202.h` are no longer installed. The functions compute the same results.
- The pkg-config files no longer add `-std=c++17` to the compiler flags ([PR #769](https://github.com/microsoft/SEAL/pull/769)). Code that uses a C++17 build of Microsoft SEAL must select C++17 or newer itself; compiling it as an older C++ version now fails with a clear error message, except with MSVC, where the headers adapt to the language version.
- `Serialization.SEALHeader` in .NET now defaults to `ComprModeType.None`, as in C++.
- Batching now requires a prime `plain_modulus`, as the documentation of `BatchEncoder` already said. For some composite values, `using_batching` was `true` or `false` at random, and data encoded with one `SEALContext` was decoded incorrectly with another one that had the same encryption parameters. Now `using_batching` is always `false` for a composite `plain_modulus`, and creating a `BatchEncoder` throws `std::invalid_argument` ([issue #774](https://github.com/microsoft/SEAL/issues/774)).
- `Evaluator::multiply_plain` and `Evaluator::multiply_plain_inplace` now always throw `std::invalid_argument` if a coefficient of a BFV or BGV plaintext is not smaller than `plain_modulus`, as the documentation already said. Until now, such a plaintext was accepted in BFV, and in BGV with ciphertexts transformed from NTT form, but it could cost much more noise budget than necessary, and very large coefficients could give an unexpected result.

### Other Changes

- With `SEAL_BUILD_DEPS=ON`, Microsoft SEAL now builds Zstandard 1.6.0, zlib 1.4, and Google Benchmark 1.10.0. Zstandard 1.6.0 fixes [CVE-2026-124851](https://www.cve.org/CVERecord?id=CVE-2026-124851): streaming decompression of malformed data, which Microsoft SEAL uses to load Zstandard-compressed objects, could expose uninitialized memory. Builds that use a pre-installed Zstandard should make sure that it includes this fix.
- Loading Zstandard-compressed data no longer accepts the obsolete Zstandard formats v0.5 through v0.7, which Microsoft SEAL never wrote. The bundled Zstandard is built without support for them.
- Microsoft SEAL now supports big-endian platforms ([PR #770](https://github.com/microsoft/SEAL/pull/770)). Data is saved in little-endian byte order on every platform, so the serialization format is unchanged, and data saved on a big-endian platform can be loaded on a little-endian one, and vice versa. Data that Microsoft SEAL 4.5 or earlier saved on a big-endian platform cannot be loaded. Hashes of encryption parameters (`parms_id`) and the output of the seeded random number generators are also the same on both.
- Fixed `Evaluator::multiply_plain` and `Evaluator::multiply_plain_inplace` to multiply by `-k` instead of `t - k`, where `t` is the plaintext modulus, when the plaintext has a single nonzero coefficient `t - k` that represents a negative number. This affected BFV, and BGV with ciphertexts transformed from NTT form, when every prime in the coefficient modulus is larger than `t`. It cost up to `log2(t)` bits of noise budget and could make the result decrypt incorrectly ([issue #772](https://github.com/microsoft/SEAL/issues/772)).
- Fixed `CKKSEncoder::decode` to compute the absolute value of a negative coefficient exactly before converting it to `double`. Depending on the coefficient modulus, negative coefficients could lose precision, or become infinite near the largest finite `double` ([issue #773](https://github.com/microsoft/SEAL/issues/773)).
- Fixed `Evaluator::multiply_plain` and `Evaluator::multiply_plain_inplace` in CKKS for a ciphertext and a plaintext in coefficient form. The results were wrong when a plaintext coefficient was `2^64 - k`, which represents the negative number `-k`. Plaintexts created by `CKKSEncoder` are in NTT form and were not affected.
- Fixed `Evaluator::add`, `Evaluator::add_inplace`, `Evaluator::sub`, `Evaluator::sub_inplace`, and `Evaluator::add_many` for BGV ciphertexts with different correction factors when `plain_modulus` is composite. The ciphertexts are multiplied by scalars that make their correction factors equal, and these scalars could be much larger than necessary. This cost noise budget and could make the result decrypt incorrectly ([issue #775](https://github.com/microsoft/SEAL/issues/775)).
- Improved the performance of `Evaluator::multiply_plain` and of `Evaluator::transform_to_ntt` for plaintexts in BFV and BGV, and of encryption, `Evaluator::add_plain`, and `Evaluator::sub_plain` in BGV, when the plaintext modulus is larger than a prime in the coefficient modulus. The results are the same.
- Fixed the .NET wrapper to throw exceptions for errors from the native library when it runs on Mono, the runtime that .NET 10 and earlier use by default for Android and iOS apps. On Mono these errors were ignored, so a function could fail without any indication.
- Fixed the NuGet package created from a local build on an Arm-based computer, such as a Mac with Apple Silicon. By default, the native library was stored in the folder for x64, so programs that used the package failed with a `DllNotFoundException`. The commands in `dotnet/nuget/NUGET.md` also work again.
- The serialization examples no longer require ZLIB or Zstandard.

## Version 4.7.3

- Fixed `Evaluator::add`, `Evaluator::add_inplace`, `Evaluator::sub`, `Evaluator::sub_inplace`, and `Evaluator::add_many` for BGV ciphertexts with different correction factors to multiply an operand by `-k` instead of `t - k`, where `t` is the plaintext modulus. This cost up to `log2(t)` bits of noise budget and could make the result decrypt incorrectly ([issue #768](https://github.com/microsoft/SEAL/issues/768)).
- Fixed `Evaluator::add_inplace` and `Evaluator::sub_inplace` for BGV ciphertexts with different correction factors, which could leave `encrypted1` decrypting incorrectly when they threw `std::bad_alloc`.
- `is_valid_for` and `is_metadata_valid_for` now reject BGV ciphertexts whose correction factor is not invertible modulo the plaintext modulus, which is possible only with a composite plaintext modulus and never produced by Microsoft SEAL. Loading such a ciphertext now fails, and `Decryptor` and `Evaluator` functions throw `std::invalid_argument` for it.

## Version 4.7.2

- Worked around a GCC 15 bug that made `CKKSEncoder::decode` return incorrect results on x86-64 when FMA instructions are enabled, for example with `-march=native` or `-march=x86-64-v3`.
- Fixed an off-by-one error in the rejection sampling of `util::sample_poly_uniform`, which made its output very slightly non-uniform ([PR #764](https://github.com/microsoft/SEAL/pull/764)).
- Fixed `util::sample_poly_normal` to round the noise to the nearest integer instead of truncating it, which reduced its standard deviation from 3.2 to about 2.83. This affected only builds with `SEAL_USE_GAUSSIAN_NOISE=ON` ([PR #765](https://github.com/microsoft/SEAL/pull/765)).
- Loading no longer interprets arbitrary data as a Microsoft SEAL 3.4 header, and accepts Microsoft SEAL 3.x headers only from versions 3.4 through 3.7.
- Fixed `Evaluator::mod_switch_to_inplace` for plaintexts to throw `std::invalid_argument` for an invalid plaintext, as documented, also when the plaintext is already at the target level.
- Fixed `CKKSEncoder::encode` for a single `double` to accept the same scales as the other overloads. It also accepted subnormal scales and scales one bit larger than the others allow.
- Fixed a data race when the allocation statistics of a thread-safe memory pool, such as `MemoryPoolHandle::alloc_byte_count`, are read while other threads allocate from it.

## Version 4.7.1

- Vectorized modular addition, subtraction, and negation of polynomials, which speeds up for example `Evaluator::add`, `Evaluator::sub`, and `Evaluator::negate`. This uses NEON on AArch64, except with MSVC, and on x86-64 AVX-512 or AVX2 when the compiler targets them, for example with `-march=native`, and SSE2 otherwise. It requires `SEAL_USE_INTRIN=ON`, the default. With Intel HEXL, addition and subtraction still use Intel HEXL. The results do not change.
- Fixed `util::select_uint64` on x86-64 with Clang, which could return `if_true` when the condition was false but not computed by a comparison. The calls in the library were not affected.
- Fixed `util::modulo_poly_coeffs`, `util::add_poly_coeffmod`, `util::sub_poly_coeffmod`, `util::add_poly_scalar_coeffmod`, `util::sub_poly_scalar_coeffmod`, and `util::multiply_poly_scalar_coeffmod` with Intel HEXL for polynomials with no coefficients, which Intel HEXL rejected in Debug builds.
- Microsoft SEAL no longer uses the intrinsic `_subborrow_u64` with GCC before 7.2, which can lose the borrow between calls with optimizations enabled.
- Noted in README.md that Intel HEXL improves performance only on processors with AVX-512, and makes most operations slower on others.

## Version 4.7.0

### Breaking Changes

- The install directories and library names no longer contain the version number: headers go to `include/seal`, the CMake package to `lib/cmake/SEAL`, and the static libraries are `libseal.a` and `libsealc.a` (`seal.lib` and `sealc.lib` with MSVC). Different versions can no longer be installed side by side. With `SEAL_BUILD_DEPS=ON`, the Microsoft GSL headers go to `include/seal/thirdparty`.
- Removed the CMake option `SEAL_AVOID_BRANCHING`. Conditional selections in critical functions are now always written without branches, in inline assembly with GCC and Clang on x86-64 and AArch64.
- Removed the macro `SEAL_COND_SELECT`, which `util::select_uint64` replaces.

### Performance Improvements

- Improved performance throughout the library, for example in BFV multiplication, key switching (relinearization and rotations), modulus switching, rescaling, encryption, decryption, `Evaluator::multiply_plain`, and the NTT.
- These improvements do not change any results: given the same randomness, keys, ciphertexts, and decryptions are identical to those of Microsoft SEAL 4.6.2, except where the bugs listed below are fixed. Noise growth and the choice of encryption parameters are unchanged.

### New Features

- Added `Evaluator::rotate_rows` and `Evaluator::rotate_vector` overloads that rotate a ciphertext by several steps at once. Steps that have their own Galois keys share work, which is faster than separate rotations, and the results are the same. Added `Evaluator_RotateRowsMany` and `Evaluator_RotateVectorMany` to the C API, and `Evaluator.RotateRows` and `Evaluator.RotateVector` overloads to the .NET wrapper.
- Added functions to `seal::util`, such as out-of-place NTTs.

### Bug Fixes

- Fixed key switching (relinearization, rotations, and `Evaluator::apply_galois`), which could give incorrect results with more than 65 coefficient modulus primes.
- Fixed `Evaluator::relinearize` for ciphertexts of size greater than 3, which need relinearization keys that `KeyGenerator` does not create.
- Fixed `Evaluator::multiply` and `Evaluator::square` to throw `std::invalid_argument` for a ciphertext of size 0. Multiplying one by a ciphertext of size 3 or more could dereference a null pointer, and squaring one threw `std::logic_error`.
- Fixed `Evaluator::multiply`, `Evaluator::square`, `Evaluator::relinearize`, `Evaluator::add_plain`, `Evaluator::sub_plain`, `Evaluator::apply_galois`, and the functions for modulus switching, rotation, and conjugation to throw `std::invalid_argument` for an uninitialized memory pool, as documented, instead of `std::logic_error` or no exception.
- Fixed `util::modulo_poly_coeffs` with Intel HEXL, which could return incorrect results for moduli of less than 14 bits and corrupt memory for the moduli 2 and 4. This could affect BGV with plaintext moduli of less than 14 bits.
- Fixed the CMake configuration with CMake 4 when Microsoft SEAL downloads and builds Intel HEXL.
- Fixed the CMake configuration on Unix-like systems when the shared SEAL_C library is built with Intel HEXL.
- Fixed the CMake configuration building dependencies outside the build directory when their sources are given with `FETCHCONTENT_SOURCE_DIR_<name>`.
- Fixed the pkg-config files pointing to `lib` when the libraries are installed to another directory, such as `lib64`.
- Fixed unused parameter warnings in C++14 builds with GCC and Clang.
- Fixed building as C++17 with the debug mode of libstdc++ (`_GLIBCXX_DEBUG`): comparisons of `util::ReverseIter` did not compile.

### Other Changes

- Lifting plaintext coefficients to the coefficient modulus no longer branches when the plain modulus is larger than one of the coefficient modulus primes, which it did even with `SEAL_AVOID_BRANCHING`.
- Public-key encryption now also erases its intermediate encryption of zero from memory.

## Version 4.6.2

- Fixed the CMake configuration failing with "Microsoft GSL: not found" when Microsoft SEAL is built with an installed Microsoft GSL 5 (`SEAL_BUILD_DEPS=OFF`). The CMake package of Microsoft GSL accepts requests only for its own major version, so Microsoft SEAL now requests no version and requires Microsoft GSL 4.0 or newer ([PR #763](https://github.com/microsoft/SEAL/pull/763)).
- Updated dependency versions: Microsoft GSL to 5.0.1, GoogleTest to 1.18.0.

## Version 4.6.1

- Fixed incorrect results of all modular arithmetic when Microsoft SEAL is compiled with MSVC for ARM64. When the `__umulh` intrinsic was used, `util::multiply_uint64` returned the two halves of the 128-bit product in the wrong order. `__umulh` is used by default when building on an ARM64 machine, and when installing from vcpkg for ARM64. The problem was introduced in Microsoft SEAL 4.3.0.
- Fixed the first CMake configuration failing with a `try_run` error when cross-compiling without `CMAKE_CROSSCOMPILING_EMULATOR`. The checks for intrinsics and `memset_s` now only compile their test programs in that case.

## Version 4.6.0

- Added `compr_mode_type::bitpack` (`ComprModeType.BitPack` in .NET), a serialization mode that removes the always-zero high-order bits of the 64-bit words in ciphertext and key data, as well as low-order bits that are zero in all of them, such as bits an application has cleared ([PR #758](https://github.com/microsoft/SEAL/pull/758)). For such data it is typically smaller and faster than Zstandard, but it is not a general-purpose compressor: for other data, such as plaintexts, Zstandard can produce much smaller output. Bit-packing requires no external library and is always available, but it is not the default compression mode and performs no integrity checking.
- Bit-packed objects use serialization format version 4.6, so earlier releases of Microsoft SEAL reject them as incompatible. Added `Serialization::format_version_minor_bitpack`. `Serialization::Save` writes at least this format version for bit-packed objects, and `Serialization::IsValidHeader` rejects bit-packed data with an older format version.
- Building Microsoft SEAL for a big-endian platform now fails with an error. Microsoft SEAL saves data in the platform's byte order and has never supported big-endian platforms: data saved on a big-endian platform cannot be loaded on a little-endian one, or vice versa.

## Version 4.5.1

- Fixed loading of zlib- or Zstandard-compressed objects to throw an exception instead of terminating the process with `std::terminate` when the input ends before the compressed data does. This affected truncated input on a non-seekable stream, and a truncated compressed object nested in another compressed object, such as the data of a `Ciphertext`, on any stream. The problem was introduced in Microsoft SEAL 4.3.3.
- Fixed undefined behavior in `util::compare_uint` for operands of zero length.
- Fixed AddressSanitizer reporting use-after-poison when Microsoft SEAL is built with AddressSanitizer and saves with Zstandard compression. Zstandard poisons parts of its workspace, which it allocates from a Microsoft SEAL memory pool, and does not unpoison them when it frees the workspace, so Microsoft SEAL now unpoisons the memory before returning it to the pool.

## Version 4.5.0

- `SEALHeader` now records the serialization format version instead of the library version: 4.1 for NTT-form ciphertexts (BGV ciphertexts are in NTT form since Microsoft SEAL 4.1), and 4.0 for everything else. Microsoft SEAL 4.0 can now load objects saved by this version, except NTT-form ciphertexts (BGV, CKKS, or BFV transformed to NTT form) and encryption parameters with more than 64 coefficient modulus primes. Microsoft SEAL 4.1-4.3 still cannot load objects saved by this version. The serialization format is otherwise unchanged. `SEALHeader` version fields no longer identify the library that wrote the object.
- Added `Serialization::format_version_major`, `Serialization::format_version_minor`, `Serialization::format_version_minor_ntt_ciphertext`, and an optional `version_minor` parameter to `Serialization::Save`.
- Added `Serialization_FormatVersionMajor` and `Serialization_FormatVersionMinor` to the C API, and `Serialization.FormatVersionMajor` and `Serialization.FormatVersionMinor` to the .NET wrapper.
- `MemoryPoolHandle::operator==` and `operator!=` are now `const`, so `const` handles can be compared; C++20 compilers without P2468 no longer report the comparison as ambiguous ([issue #710](https://github.com/microsoft/SEAL/issues/710)).
- Fixed undefined behavior in `util::set_uint` for a self assignment to a shorter result.
- Fixed multiple definition link errors with GCC when Microsoft SEAL is built as C++14 and linked with code compiled as C++17 or newer.
- Fixed `SEAL_USE_CXX17=OFF` to build Microsoft SEAL as C++14 also with compilers that default to C++17 or newer, such as GCC 11 or newer. A C++ standard set with `CMAKE_CXX_STANDARD` takes precedence.
- Fixed the pkg-config files `seal.pc` and `seal_shared.pc` to require all of Microsoft GSL, zlib, Zstandard, and Intel HEXL that Microsoft SEAL was built with when `SEAL_BUILD_DEPS=OFF`. The requirements are now listed in a single `Requires` field, as pkg-config and vcpkg use only one.
- Fixed ignored `[[nodiscard]]` results, an unqualified `std::move`, and unused lambda captures in the tests ([issue #710](https://github.com/microsoft/SEAL/issues/710)).

## Version 4.4.5

- Fixed `seal::random_bytes` to fill the caller's buffer with `std::memcpy` instead of storing through a `reinterpret_cast` `std::uint32_t` pointer.

## Version 4.4.4

- Fixed `CKKSEncoder::encode(std::int64_t, ...)` ([issue #757](https://github.com/microsoft/SEAL/issues/757)) to encode negative values whose magnitude exceeds a coefficient modulus, and to handle `INT64_MIN` without undefined behavior.
- Fixed `Evaluator::add_many` and `Evaluator::multiply_many` ([issue #759](https://github.com/microsoft/SEAL/issues/759)) to validate every input ciphertext, including for a single-element vector.
- Fixed `Evaluator::add_many` ([issue #760](https://github.com/microsoft/SEAL/issues/760)) to leave `destination` unchanged when it throws, and documented the state of `destination` for the other destination-taking overloads.
- Fixed `Evaluator::apply_galois_inplace` ([issue #761](https://github.com/microsoft/SEAL/issues/761)) to validate the selected Galois key before modifying the ciphertext.
- Fixed `Plaintext_SwapData` in the C API ([issue #762](https://github.com/microsoft/SEAL/issues/762)) to keep the coefficient count in sync with the installed buffer, and to reject a swap that would resize an NTT transformed plaintext; a shorter buffer left later reads out of bounds.
- Fixed `Evaluator::relinearize`, `Evaluator::exponentiate`, `Evaluator::mod_switch_to`, and `Evaluator::mod_reduce_to` to validate the ciphertext on the paths that return without performing any operation.
- Fixed `Evaluator::multiply_plain` to verify that the ciphertext and plaintext match before transforming the ciphertext.
- Fixed undefined behavior for the most negative representable rotation step in `GaloisTool::get_elt_from_step` and `util::naf`.

## Version 4.4.3

- Fixed null-output-pointer dereferences in the C API ([issue #753](https://github.com/microsoft/SEAL/issues/753)): `ContextData_Parms` and `Modulus_Create2` wrote the created handle without validating the output pointer.
- Fixed null-element dereferences in the C API ([issue #754](https://github.com/microsoft/SEAL/issues/754)): `EncParams_SetCoeffModulus`, `Evaluator_AddMany`, `Evaluator_MultiplyMany`, and `KSwitchKeys_AddKeyList` validated the handle array but not its elements.
- Fixed `EncParams_GetPlainModulus` ([issue #755](https://github.com/microsoft/SEAL/issues/755)) to return an independently allocated `Modulus`, owned by the caller.
- Fixed multiple instances where a C++ exception could leak across the C API boundary, resulting in process termination.
- Fixed some bugs and improved unit tests.
- Improved MinGW CI pipeline to cover also `sealc`.
- Added C++14 CI jobs for Windows, with both MSVC and MinGW.
- Added documentation in [README.md](README.md) for building with MinGW-w64 on Windows.
- Added a configure-time aligned allocator check.
- Fixed a bug where `SEAL_USE_INTRIN=OFF` was in some cases not taking effect properly in an existing build tree.
- Fixed a bug in `seal_combine_archives`.
- Updated dependencies.

## Version 4.4.2

- Fixed null-pointer dereferences in the C API ([issue #752](https://github.com/microsoft/SEAL/issues/752)): `Plaintext_Set4`, `CKKSEncoder_Encode1`, and `CKKSEncoder_Encode2` validated the target object but not the caller-provided input array, and crashed instead of returning `E_POINTER`.
- Fixed `Modulus_ConstRatio` to reject a null output buffer with `E_POINTER` instead of writing to it.

## Version 4.4.1

- Fixed the MinGW-w64 build on Windows ([issue #750](https://github.com/microsoft/SEAL/issues/750)): `SEAL_MALLOC`/`SEAL_FREE` now use `_aligned_malloc`/`_aligned_free` on Windows, where libstdc++ does not provide `std::aligned_alloc`.
- Fixed merging of bundled static dependencies into `libseal` on Windows hosts with non-MSVC archivers; the archiver is now taken from `CMAKE_AR` and object files are enumerated by CMake instead of being passed as an unexpanded `*.o` wildcard.
- Added a MinGW-w64 CI job.
- Fixed some bugs in CI pipelines.

## Version 4.4.0

- **Critical security update:** all users should upgrade to Microsoft SEAL 4.4.0 as soon as possible.
- Hardened untrusted deserialization.
- Restored loading of objects serialized by earlier Microsoft SEAL 4.x minor releases; the wire format is unchanged.
- Fixed native memory-safety and concurrency defects across ciphertext evaluation and memory management.
- Hardened the C ABI and .NET wrapper against various failures.
- Strengthened cryptographic input validation and release-build/dependency security controls.

## Version 4.3.3

- Hardened `Serialization::Load` against hostile input by bounding deserialized `KSwitchKeys`/`GaloisKeys`/`RelinKeys` dimensions and rejecting a `SEALHeader` whose size exceeds the available input, including on non-seekable streams.
- Hardened loading of zlib/zstd-compressed objects against decompression bombs by inflating on demand; the wire format is unchanged.
- Fixed the Windows `RtlGenRandom` fallback to fill the entire requested buffer and to cast its length safely to `ULONG`.
- Noted in `SECURITY.md` that `Decryptor::invariant_noise_budget` can leak the secret key on attacker-chosen ciphertexts.
- Documented in `Evaluator` (C++ and .NET) the NTT-domain `multiply_plain` accumulation pattern for repeated plaintext-ciphertext products ([issue #744](https://github.com/microsoft/SEAL/issues/744)).

## Version 4.3.2

- Switched the macOS install RPATH to loader-relative (`@loader_path`) and disabled `CMAKE_INSTALL_RPATH_USE_LINK_PATH`. No effect on the default static build or the NuGet artifact.
- Tightened `dotnet/nuget/SEALNet.targets` to match `iossimulator-arm64` only; Intel Mac iOS-simulator targets are not supported.
- `SEAL_SECURE_COMPILE_OPTIONS` (default `OFF`) now also enables stack canaries, libstdc++/libc++ hardening, and ELF link-time hardening on GCC/Clang.
- Documented in `decryptor.h` and `Decryptor.cs` that `invariant_noise_budget` can leak information about the secret key on attacker-chosen ciphertexts and is unreliable as a correctness signal once the noise exceeds `q/2` ([issue #742](https://github.com/microsoft/SEAL/issues/742)).

## Version 4.3.1

- Merged [(PR #740)](https://github.com/microsoft/SEAL/pull/740): Removed the version restriction on `find_package(HEXL)`, which was incompatible with HEXL's exact-version `HEXLConfigVersion.cmake`.
- Merged [(PR #741)](https://github.com/microsoft/SEAL/pull/741): Added a warmup pass to `sealbench` to eliminate an observed slowdown due to cold instruction cache, page faults, and an uninitialized memory pool ([issue #625](https://github.com/microsoft/SEAL/issues/625)).

## Version 4.3.0

- Merged [(PR #734)](https://github.com/microsoft/SEAL/pull/734): Fixed `IterTuple` constructors that returned references to local temporaries.
- Merged [(PR #738)](https://github.com/microsoft/SEAL/pull/738): Fixed out-of-bounds read in `Serialization_IsCompatibleVersion` and `Serialization_IsValidHeader` (C API).
- Fixed undefined behavior in CKKS encoding reported in [(issue #732)](https://github.com/microsoft/SEAL/issues/732) by [Wowblk](https://github.com/Wowblk), and other instances of a similar broken pattern.
- Bumped .NET target framework from `net8.0` to `net10.0`.
- Updated dependency versions: Google Benchmark to 1.9.5, GoogleTest to 1.17.0, MSGSL to 4.2.1, zlib to 1.3.2.
- Added `cmake/ios_xcframework.cmake` and a CI artifact that produces `libseal-<ver>.xcframework` and `libsealc-<ver>.xcframework` in one command.
- Added `CMakePresets.json` for Windows, Linux, and macOS development.
- No further releases will be published to NuGet.org. Users who want newer versions in .NET projects should build their own NuGet package from source.

## Version 4.2.0

- Merged [(PR #729)](https://github.com/microsoft/SEAL/pull/729): Updated `zlib` and `zstd` versions.
- Updated Intel HEXL, Google Benchmark, GTest, MSGSL dependency versions.
- Updated Blake2xb and Shake256 implementations (courtesy of [https://github.com/BLAKE2/BLAKE2](https://github.com/BLAKE2/BLAKE2) and [https://github.com/pq-crystals/kyber](https://github.com/pq-crystals/kyber/), respectively).
- Significant improvements to the build system, including numerous bug fixes and better support for multi-configuration generators.

## Version 4.1.2

- Merged [(PR #619)](https://github.com/microsoft/SEAL/pull/619): Removed unqualified calls to `std::move`.
- Merged [(PR #651)](https://github.com/microsoft/SEAL/pull/651): Fixed filename typos in native examples.
- Merged [(PR #662)](https://github.com/microsoft/SEAL/pull/662) and [(PR #666)](https://github.com/microsoft/SEAL/pull/666): Fixed broken links in [README.md](README.md).
- Merged [(PR #669)](https://github.com/microsoft/SEAL/pull/669): Removed extra semicolons that caused compiler warnings.

### Hotfix - 6/13/2024

- Merged [(PR #688)](https://github.com/microsoft/SEAL/pull/688): Fixed incorrect version numbers in [native/tests/CMakeLists.txt](native/tests/CMakeLists.txt).

### Hotfix - 7/10/2024

- Merged [(PR #695)](https://github.com/microsoft/SEAL/pull/695): Fixed incorrect version numbers in [native/examples/CMakeLists.txt](native/examples/CMakeLists.txt)

## Version 4.1.1

### Bug Fixes

- Fixed detection of intrinsics on M1 Macs [(PR #597)](https://github.com/microsoft/SEAL/pull/597).
- Fixed old dependency version numbers in [README.md](README.md) [(PR #596)](https://github.com/microsoft/SEAL/pull/596).
- Fixed release date typo in [README.md](README.md).

## Version 4.1.0

### Features

- The BGV scheme now keeps ciphertexts in NTT form. BGV ciphertext multiplication is much faster than version 4.0.0.
- When a BGV ciphertext saved by previous versions is loaded in the current version, it is automatically converted to NTT form.
- Increased `SEAL_COEFF_MOD_COUNT_MAX`, the maximum number of primes that define the coefficient modulus, from 64 to 256.

### Other Fixes

- Fixed typos [(PR #590)](https://github.com/microsoft/SEAL/pull/590).
- Added $schema to cgmanifest.json [(PR #558)](https://github.com/microsoft/SEAL/pull/558).
- Fixed typos [(PR #512)](https://github.com/microsoft/SEAL/pull/512).
- Fixed typos [(PR #530)](https://github.com/microsoft/SEAL/pull/530).
- Fixed typos [(PR #509)](https://github.com/microsoft/SEAL/pull/509).
- Added missing `const` qualifiers [(PR #556)](https://github.com/microsoft/SEAL/pull/556).
- Added vcpkg installation instructions [(PR #562)](https://github.com/microsoft/SEAL/pull/562).
- Fixed an issue in specific environments where allocation fails without throwing `std::bad_alloc`.
- Fixed comments (C++) and C/.NET wrapper implementation of an exception thrown by `invariant_noise_budget`.

### Major API Changes

- Added new public methods `mod_reduce_xxx(...)` (native) and `ModReduceXxx(...)` (dotnet) to the class `Evaluator`.

## Version 4.0.0

### Features

- Added BGV scheme [(PR 283)](https://github.com/microsoft/SEAL/pull/283). Thanks, [Alibaba Gemini Lab](https://alibaba-gemini-lab.github.io/)!
- Added a new example "BGV basics" to native and dotnet.
- Loading objects serialized by Microsoft SEAL v3.4+ are supported.
- Updated versions of dependencies: GoogleTest from 1.10.0 to 1.11.0 and GoogleBenchmark from 1.5.2 to 1.6.0.

### Other Fixes

- Fixed an ambiguous comment [(PR 375)](https://github.com/microsoft/SEAL/pull/375).

### Major API Changes

- Added `seal::scheme_type::bgv`.
- Added a new public method `parms_id()` (native) to the class `EncryptionParameters`.
- Added a new public method `Create(...)` (native and dotnet) with three inputs in the class `CoeffModulus`.
- Added a new public method `correction_factor()` (native) or `CorrectionFactor()` (dotnet) to the class `Ciphertext`.
- Removed the friendship of the class `EncryptionParameters` to the class `SEALContext`.

### File Changes

- `native/bench/bgv.cpp` is added.
- Examples are renamed and extended.

## Version 3.7.3

### Features

- All output files including downloaded thirdparty dependencies and Visual Studio project and solution files will be created in the build directory [(PR 427)](https://github.com/microsoft/SEAL/pull/427).
- Reduced `util::try_minimal_primitive_root` search iterations by half [(PR 430)](https://github.com/microsoft/SEAL/pull/430). Thanks, [zirconium-n](https://github.com/zirconium-n)!
- Updated .Net SDK version to 6.0.x and supported Visual Studio version to 17 2022.
- Added `SEAL_AVOID_BRANCHING` option to eleminate branching in critical functions when Microsoft SEAL is built with maliciously inserted compiler flags.

### Bug Fixes

- Removed exceptions in `KeyGenerator::CreateGaloisKeys` when inputs do not include steps so that even when `EncryptionParameterQualifiers::using_batching` is false Galois automorphisms are still available.

### File Changes

- `dotnet/SEALNet.sln` is removed.
- `dotnet/SEALNet.sln.in` is added.

## Version 3.7.2

### Bug Fixes

- Fixed a bug when Intel HEXL is used [(Issue 411)](https://github.com/microsoft/SEAL/issues/411) [(PR 414)](https://github.com/microsoft/SEAL/pull/414).
- Fixed an abnormal benchmark case due to AVX512 transitions when Intel HEXL is used [(PR 416)](https://github.com/microsoft/SEAL/pull/416).

## Version 3.7.1

### Bug Fixes

- Fixed compiler and linker errors in downstream projects when Microsoft SEAL is built with `SEAL_BUILD_DEPS=ON` and `SEAL_USE_INTEL_HEXL=ON`.
- Updated CMake minimum requirement to 3.13.

### File Changes

- `native/src/seal/util/intel_seal_ext.h` is removed.
- `native/src/seal/util/intel_seal_ext.cpp` is removed.

## Version 3.7.0

### Features

- Improved the performance of `Evaluator::multiply`, `Evaluator::multiply_inplace`, and `Evaluator::square` in the BFV scheme for default parameters with degree `4096` or higher.
- Improved the performance of decryption [(PR 363)](https://github.com/microsoft/SEAL/pull/363).
- Updated to HEXL version 1.2.1 [(PR 375)](https://github.com/microsoft/SEAL/pull/375).
- Added more benchmark cases [(PR 379)](https://github.com/microsoft/SEAL/pull/379).

### Minor API Changes

- `const` methods in `SEALContext` and `SEALContext::ContextData` classes that used to return a pointer or reference now have a preceeding `const` qualifier.

### Bug Fixes

- Fixed failed tests on PowerPC architecture [(Issue 360)](https://github.com/microsoft/SEAL/issues/360).

## Version 3.6.6

### Bug Fixes

- Fixed an error when loading seeded ciphertexts serialized by v3.4.x from v3.5.0+.
- Fixed failed tests on ARM64 architecture [(Issue 347)](https://github.com/microsoft/SEAL/issues/347).

### Other

- Improved HEXL NTT integration [(PR 349)](https://github.com/microsoft/SEAL/pull/349).
- Improved CKKS ciphertext multiplication [(PR 346)](https://github.com/microsoft/SEAL/pull/346).
- Improved CKKS ciphertext square [(PR 353)](https://github.com/microsoft/SEAL/pull/353), except that with GNU G++ compiler and `1024` degree there is a huge penalty in execution time.
Users should switch from GNU G++ in this specific parameter setting if CKKS square is used.

## Version 3.6.5

### New Features

- Updated the dependency Intel HEXL to v1.1.0 [(PR 332)](https://github.com/microsoft/SEAL/pull/332).
- Integrated more optimizations from Intel HEXL to Microsoft SEAL.
- Intel HEXL now uses Microsoft SEAL's memory pool, so that memory allocation reported by Microsoft SEAL is more accurate.

### Bug Fixes

- Fixed typos in comments [(PR 328)](https://github.com/microsoft/SEAL/pull/328).
- Fixed a bug in `DWTHandler` [(Issue 330)](https://github.com/microsoft/SEAL/issues/330).
- Fixed failing tests when `SEAL_USE_ZLIB=OFF` and `SEAL_USE_ZTD=OFF` [(PR 332)](https://github.com/microsoft/SEAL/pull/332).
- Fixed shared library build when `SEAL_USE_HEXL=ON` [(PR 332)](https://github.com/microsoft/SEAL/pull/332).
- Added missing `const` qualifiers to several members of `BatchEncoder` and `Evaluator` [(PR 334)](https://github.com/microsoft/SEAL/pull/334).

## Version 3.6.4

### New Features

- Enabled [AddressSanitizer](https://github.com/google/sanitizers/wiki/AddressSanitizer) and [LeakSanitizer](https://github.com/google/sanitizers/wiki/AddressSanitizerLeakSanitizer) when building Microsoft SEAL [tests](native/tests/CMakeLists.txt) in Debug mode on Unix-like systems, based on [(PR 318)](https://github.com/microsoft/SEAL/pull/318).

### Bug Fixes

- Fixed `alloc-dealloc-mismatch` issues resolved by [(PR 318)](https://github.com/microsoft/SEAL/pull/318).
- Fixed wrong descriptions in [serializable.h](native/src/seal/serializable.h) and [Serializable.cs](dotnet/src/Serializable.cs) reported in [(Issue 316)](https://github.com/microsoft/SEAL/issues/316).

## Version 3.6.3

### New Features

- Added support to build Microsoft SEAL out of the box with [emscripten](https://emscripten.org/) [(PR 306)](https://github.com/microsoft/SEAL/pull/306).
- Added support to build Microsoft SEAL with [Intel HEXL](https://github.com/intel/hexl) as an optional dependency [(PR 312)](https://github.com/microsoft/SEAL/pull/312).

### Other

- Improved the error message when attempting to configure with `BUILD_SHARED_LIBS=ON` and `SEAL_BUILD_SEAL_C=ON` [(Issue 284)](https://github.com/microsoft/SEAL/issues/284).
- Added `seal::random_bytes` function in [randomgen.h](native/src/seal/randomgen.h).
- Removed redundant `is_metadata_valid_for` invocations reported in [(Issue 313)](https://github.com/microsoft/SEAL/issues/313).
- Minor bug fixes

### File Changes

- [cmake/ExternalIntelHEXL.cmake](cmake/ExternalIntelHEXL.cmake)
- [native/src/seal/util/intel_seal_ext.h](native/src/seal/util/intel_seal_ext.h)

#### New files

## Version 3.6.2

### Hotfix - 2/18/2021

- Merged pull request [(PR 282)](https://github.com/microsoft/SEAL/pull/282) with typo and minor bug fixes.

### Bug Fixes

- Fixed an issue [(Issue 278)](https://github.com/microsoft/SEAL/issues/278) in finding ZLIB header files when building SEAL with `BUILD_SHARED_LIBS=ON`.
- Fixed a member variable initialization order bug in [SafeByteBuffer](native/src/seal/util/streambuf.h).

### New Features

- Added benchmarks that depend on Google Benchmark in [native/bench](native/bench).

### Other

- Changed low-level code that reduces the runtime difference among code generated by msvc, gcc, and clang.
- Using ARM64 intrinsics for better performance [(PR 269)](https://github.com/microsoft/SEAL/pull/269).

## Version 3.6.1

- Fixed a bug reported in [(Issue 248)](https://github.com/microsoft/SEAL/issues/248) and [(Issue 249)](https://github.com/microsoft/SEAL/issues/249): in in-place Zstandard compression the input buffer head location was not correctly updated, resulting in huge memory use.

## Version 3.6.0

### Hotfix - 12/2/2020

- Fixed an issue with CMake system where a shared Zstandard was not correctly handled (it is not supported).

### Hotfix - 11/17/2020

- Fixed an issue with CMake system where `BUILD_SHARED_LIBS=ON` and `SEAL_BUILD_DEPS=ON` resulted in Zstandard header files not being visible to the build [(Issue 242)](https://github.com/microsoft/SEAL/issues/242).

### Hotfix - 11/16/2020

- Fixed issues with CMake system overwriting existing `FETCHCONTENT_BASE_DIR` [(Issue 242)](https://github.com/microsoft/SEAL/issues/242).
- Corrected mistakes and typos in [README.md](README.md).

### New Features

- Added support for [Zstandard](https://github.com/facebook/zstd) compression as a much more efficient alternative to ZLIB.
The performance improvement is around 20&ndash;30x.
- Added support for iOS in the [NuGet package of Microsoft SEAL](https://www.nuget.org/packages/Microsoft.Research.SEALNet).
- The build system is unified for all platforms.
There is no longer a Visual Studio solution file (`seal.sln`) for Windows.
There is a separate solution file for the dotnet library ([dotnet/SEALNet.sln](dotnet/SEALNet.sln)).
- Added support for Shake256 (FIPS-202) XOF for pseudo-random number generation in addition to the default Blake2xb (faster).
- Microsoft SEAL 3.6 is backwards compatible with 3.4 and 3.5 when deserializing, but it does not support serializing in the old formats.

### Major API Changes

- All C++ `enum` labels are consistently in lowercase. Most importantly, `scheme_type::BFV` and `scheme_type::CKKS` are changed to `scheme_type::bfv` and `scheme_type::ckks`.
- Changed `seal::SEAL_BYTE` to `seal::seal_byte`; all uppercase names are used only for preprocessor macros.
- Removed `BatchEncoder` API for encoding and decoding `Plaintext` objects inplace.
This is because a `Plaintext` object with slot-data written into the coefficients is (confusingly) not valid to be used for encryption.
- Removed `IntegerEncoder` and `BigUInt` classes.
`IntegerEncoder` results in inefficient homomorphic evaluation and lacks sane correctness properties, so it was basically impossible to use in real applications.
The `BigUInt` class was only used by the `IntegerEncoder`.
- All `Encryptor::encrypt` variants have now two overloads: one that takes a `Ciphertext` out-parameter, and one that returns a `Serializable<Ciphertext>`.
- Changed the names of the public key generation functions to clearly express that a new key is created each time, e.g., `KeyGenerator::create_public_key`.
- Removed the `KeyGenerator::relin_keys_local` and `KeyGenerator::galois_keys_local` functions.
These were poorly named and have been replaced with overloads of `KeyGenerator::create_relin_keys` and `KeyGenerator::create_galois_keys` that take an out-parameter of type `RelinKeys` or `GaloisKeys`.
- Renamed `IntArray` to `DynArray` (dynamic array) and removed unnecessary limitations on the object type template parameter.
- Added public API for modular reduction to the `Modulus` class.
- Added API for creating `DynArray` and `Plaintext` objects from a `gsl::span<std::uint64_t>` (C++) or `IEnumerable<ulong>` (C#).

### Minor API Changes

- Added `std::hash` implementation for `EncryptionParameters` (in addition to `parms_id_type`) so it is possible to create e.g. `std::unordered_map` of `EncryptionParameters`.
- Added API to `UniformRandomGeneratorFactory` to find whether the factory uses a default seed and to retrieve that seed.
- Added const overloads for `DynArray::begin` and `DynArray::end`.
- Added a `Shake256PRNG` and `Shake256PRNGFactory` classes.
Renamed `BlakePRNG` class to `Blake2xbPRNG`, and `BlakePRNGFactory` class to `Blake2xbPRNGFactory`.
- Added a serializable `UniformRandomGeneratorInfo` class that represents the type of an extendable output function and a seed value.
- Added [native/src/seal/version.h](native/src/seal/version.h) defining a struct `SEALVersion`.
This is used internally to route deserialization logic to correct functions depending on loaded `SEALHeader` version.

### New Build Options

- `SEAL_BUILD_DEPS` controls whether dependencies are downloaded and built into Microsoft SEAL or searched from the system.
- Only a shared library will be built when `BUILD_SHARED_LIBS` is set to `ON`. Previously a static library was always built.
- Encryption error is sampled from a Centered Binomial Distribution (CBD) by default unless `SEAL_USE_GAUSSIAN_NOISE` is set to `ON`.
Sampling from a CBD is constant-time and faster than sampling from a Gaussian distribution, which is why it is used by many of the NIST PQC finalists.
- `SEAL_DEFAULT_PRNG` controls which XOF is used for pseudo-random number generation.
The available values are `Blake2xb` (default) and `Shake256`.

### Other

- The pkg-config system has been improved.
All files related to pkg-config have been moved to [pkgconfig/](pkgconfig/).
CMake creates now also a pkg-config file `seal_shared.pc` for compiling against a shared Microsoft SEAL if `BUILD_SHARED_LIBS` is set to `ON`.
- Added `.pre-commit-config.yaml` (check out [pre-commit](https://pre-commit.com) if you are not familiar with this tool).
- Added `seal::util::DWTHandler` and `seal::util::Arithmetic` class templates that unify the implementation of FFT (used by `CKKSEncoder`) and NTT (used by polynomial arithmetic).
- The performance of encoding and decoding in CKKS are improved.
- The performance of randomness generation for ciphertexts and keys (RLWE samples) is improved.

### File Changes

#### Renamed files and directories

- `native/src/seal/intarray.h` to [native/src/seal/dynarray.h](native/src/seal/dynarray.h)
- `dotnet/src/SEALNet.csproj` to [dotnet/src/SEALNet.csproj.in](dotnet/src/SEALNet.csproj.in)
- `dotnet/tests/SEALNetTest.csproj` to [dotnet/tests/SEALNetTest.csproj.in](dotnet/tests/SEALNetTest.csproj.in)
- `dotnet/examples/SEALNetExamples.csproj` to [dotnet/examples/SEALNetExamples.csproj.in](dotnet/examples/SEALNetExamples.csproj.in)

#### New files

- [native/src/seal/util/dwthandler.h](native/src/seal/util/dwthandler.h)
- [native/src/seal/util/fips202.h](native/src/seal/util/fips202.h)
- [native/src/seal/util/fips202.c](native/src/seal/util/fips202.c)
- [native/src/seal/version.h](native/src/seal/version.h)
- [dotnet/SEALNet.sln](dotnet/SEALNet.sln)
- [.pre-commit-config.yaml](.pre-commit-config.yaml)

#### Removed files

- `dotnet/src/BigUInt.cs`
- `dotnet/src/IntegerEncoder.cs`
- `dotnet/tests/BigUIntTests.cs`
- `dotnet/tests/IntegerEncoderTests.cs`
- `native/examples/SEALExamples.vcxproj`
- `native/examples/SEALExamples.vcxproj.filters`
- `native/src/CMakeConfig.cmd`
- `native/src/SEAL_C.vcxproj`
- `native/src/SEAL_C.vcxproj.filters`
- `native/src/SEAL.vcxproj`
- `native/src/SEAL.vcxproj.filters`
- `native/src/seal/biguint.h`
- `native/src/seal/biguint.cpp`
- `native/src/seal/intencoder.h`
- `native/src/seal/intencoder.cpp`
- `native/tests/packages.config`
- `native/tests/SEALTest.vcxproj`
- `native/tests/SEALTest.vcxproj.filters`
- `native/tests/seal/biguint.cpp`
- `native/tests/seal/intencoder.cpp`
- `thirdparty/`
- `SEAL.sln`

## Version 3.5.9

### Bug fixes

- Fixed [(Issue 216)](https://github.com/microsoft/SEAL/issues/216).
- Fixed [(Issue 210)](https://github.com/microsoft/SEAL/issues/210).

## Version 3.5.8

### Other

- The bug fixed in [(PR 209)](https://github.com/microsoft/SEAL/pull/209) also affects Android. Changed version to 3.5.8 where this is fixed.

## Version 3.5.7

### Hotfix - 8/28/2020

- Merged [(PR 209)](https://github.com/microsoft/SEAL/pull/209). Thanks [s0l0ist](https://github.com/s0l0ist)!

### Bug fixes

- Fixed an omission in input validation in decryption: the size of the ciphertext was not checked to be non-zero.

### Other

- In Windows switch to using `RtlGenRandom` if the BCrypt API fails.
- Improved performance in serialization: data clearing memory pools were always used before, but now are only used for the secret key.
- Use native APIs for memory clearing, when available, instead of for-loop.

## Version 3.5.6

### Bug fixes

- Fixed a bug where setting a PRNG factory to use a constant seed did not result in deterministic ciphertexts or public keys.
The problem was that the specified PRNG factory was not used to sample the uniform part of the RLWE sample(s), but instead a fresh (secure) PRNG was always created and used.
- Fixed a bug where the `parms_id` of a `Plaintext` was not cleared correctly before resizing in `Decryptor::bfv_decrypt`.
As a result, a plaintext in NTT form could not be used as the destination for decrypting a BFV ciphertext.

### Other

- Merged pull request [(Issue 190)](https://github.com/microsoft/SEAL/pull/190) to replace global statics with function-local statics to avoid creating these objects unless they are actually used.

## Version 3.5.5

### Hotfix - 7/6/2020

- Fixed [(Issue 188)](https://github.com/microsoft/SEAL/issues/188).

### New features

- Added a struct `seal::util::MultiplyUIntModOperand` in [native/src/seal/util/uintarithsmallmod.h](native/src/seal/util/uintarithsmallmod.h).
This struct handles precomputation data for Barrett style modular multiplication.
- Added new overloads for modular arithmetic in [native/src/seal/util/uintarithsmallmod.h](native/src/seal/util/uintarithsmallmod.h) where one operand is replaced by a `MultiplyUIntModOperand` instance for improved performance when the same operand is used repeatedly.
- Changed the name of `seal::util::barrett_reduce_63` to `seal::util::barrett_reduce_64`; the name was misleading and only referred to the size of the modulus.
- Added `seal::util::StrideIter` in [native/src/seal/util/iterator.h](native/src/seal/util/iterator.h).
- Added macros `SEAL_ALLOCATE_GET_PTR_ITER` and `SEAL_ALLOCATE_GET_STRIDE_ITER` in [native/src/seal/util/defines.h](native/src/seal/util/defines.h).

### Other

- Significant performance improvements from merging pull request [(PR 185)](https://github.com/microsoft/SEAL/pull/185) and implementing other improvements of the same style (see above).
- Removed a lot of old and unused code.

## Version 3.5.4

### Bug Fixes

- `std::void_t` was introduced only in C++17; switched to using a custom implementation [(Issue 180)](https://github.com/microsoft/SEAL/issues/180).
- Fixed two independent bugs in `native/src/CMakeConfig.cmd`: The first prevented SEAL to be built in a directory with spaces in the path due to missing quotation marks. Another issue caused MSVC to fail when building SEAL for multiple architectures.
- `RNSBase::decompose_array` had incorrect semantics that caused `Evaluator::multiply_plain_normal` and `Evaluator::transform_to_ntt_inplace` (for `Plaintext`) to behave incorrectly for some plaintexts.

### Other

- Added pkg-config support [(PR 181)](https://github.com/microsoft/SEAL/pull/181).
- `seal::util::PtrIter<T *>` now dereferences correctly to `T &` instead of `T *`.
This results in simpler code, where inside `SEAL_ITERATE` lambda functions dereferences of `seal::util::PtrIter<T *>` do not need to be dereferenced a second time, as was particularly common when iterating over `ModulusIter` and `NTTTablesIter` types.
- `seal::util::IterTuple` now dereferences to an `std::tuple` of dereferences of its component iterators, so it is no longer possible to directly pass a dereferenced `seal::util::IterTuple` to an inner lambda function in nested `SEAL_ITERATE` calls.
Instead, the outer lambda function parameter should be wrapped inside another call to `seal::util::iter` before passed on to the inner `SEAL_ITERATE` to produce an appropriate `seal::util::IterTuple`.

## Version 3.5.3

### Bug Fixes

- Fixed a bug in `seal::util::IterTuple<...>` where a part of the `value_type` was constructed incorrectly.
- Fixed a bug in `Evaluator::mod_switch_drop_to_next` that caused non-inplace modulus switching to fail [(Issue 179)](https://github.com/microsoft/SEAL/issues/179). Thanks s0l0ist!

## Version 3.5.2

### Bug Fixes

- Merged pull request [PR 178](https://github.com/microsoft/SEAL/pull/178) to fix a lambda capture issue when building on GCC 7.5.
- Fixed issue where SEAL.vcxproj could not be compiled with MSBuild outside the solution [(Issue 171)](https://github.com/microsoft/SEAL/issues/171).
- SEAL 3.5.1 required CMake 3.13 instead of 3.12; this has now been fixed and 3.12 works again [(Issue 167)](https://github.com/microsoft/SEAL/issues/167).
- Fixed issue in NuSpec file that made local NuGet package generation fail.
- Fixed issue in NuSpec where XML documentation was not included into the package.

### New Features

- Huge improvements to SEAL iterators, including `seal::util::iter` and `seal::util::reverse_iter` functions that can create any type of iterator from appropriate parameters.
- Added `seal::util::SeqIter<T>` iterator for iterating a sequence of numbers for convenient iteration indexing.
- Switched functions in `seal/util/polyarithsmallmod.*` to use iterators; this is to reduce the layers of iteration in higher level code.
- Added macro `SEAL_ITERATE` that should be used instead of `for_each_n`.

### Other

- Added note in [README.md](README.md) about known performance issues when compiling with GNU G++ compared to Clang++ [(Issue 173)](https://github.com/microsoft/SEAL/issues/173).
- Merged pull requests that improve the performance of keyswitching [(PR 177)](https://github.com/microsoft/SEAL/pull/177) and rescale [(PR 176)](https://github.com/microsoft/SEAL/pull/176) in CKKS.

## Version 3.5.1

Changed version to 3.5.1. The two hotfixes below are included.

## Version 3.5.0

### Hotfix - 4/30/2020

- Fixed a critical bug [(Issue 166)](https://github.com/microsoft/SEAL/issues/166) in `Evaluator::multiply_plain_inplace`. Thanks s0l0ist!

### Hotfix - 4/29/2020

- Switched to using Microsoft GSL v3.0.1 and fixed minor GSL related issues in `CMakeLists.txt`.
- Fixed some typos in [README.md](README.md).
- Fixes bugs in ADO pipelines files.

### New Features

- Microsoft SEAL officially supports Android (Xamarin.Android) on ARM64.
- Microsoft SEAL is a CMake project (UNIX-like systems only):
  - There is now a top-level `CMakeLists.txt` that builds all native components.
  - The following CMake targets are created: `SEAL::seal` (static library), `SEAL::seal_shared` (shared library; optional), `SEAL::sealc` (C export library; optional).
  - Examples and unit tests are built if enabled through CMake (see [README.md](README.md)).
  - ZLIB is downloaded and compiled by CMake and automatically included in the library.
  - Microsoft GSL is downloaded by CMake. Its header files are copied to `native/src/gsl` and installed with Microsoft SEAL.
  - Google Test is downloaded and compiled by CMake.
- Improved serialization:
  - `Serialization::SEALHeader` layout has been changed. SEAL 3.4 objects can still be loaded by SEAL 3.5, and the headers are automatically converted to SEAL 3.5 format.
  - `Serialization::SEALHeader` captures version number information.
  - Added examples for serialization.
  - The seeded versions of `Encryptor`'s symmetric-key encryption and `KeyGenerator`'s `RelinKeys` and `GaloisKeys` generation now output `Serializable` objects. See more details in *API Changes* below.

#### For Library Developers and Contributors

We have created a set of C++ iterators that easily allows looping over polynomials in a ciphertext, over RNS components in a polynomial, and over coefficients in an RNS component.
There are also a few other iterators that can come in handy.
Currently `Evaluator` fully utilizes these, and in the future the rest of the library will as well.
The iterators are primarily intended to be used with `std::for_each_n` to simplify existing code and help with code correctness.
Please see [native/src/seal/util/iterator.h](native/src/seal/util/iterator.h) for guidance on how to use these.

We have also completely rewritten the RNS tools that were previously in the `util::BaseConverter` class.
This functionality is now split between two classes: `util::BaseConverter` whose sole purpose is to perform the `FastBConv` computation of [[BEHZ16]](https://eprint.iacr.org/2016/510) and `util::RNSTool` that handles almost everything else.
RNS bases are now represented by the new `util::RNSBase` class.

### API Changes

The following changes are explained in C++ syntax and are introduced to .NET wrappers similarly:

- New generic class `Serializable` wraps `Ciphertext`, `RelinKeys`, and `GaloisKeys` objects to provide a more flexible approach to the functionality provided in release 3.4 by `KeyGenerator::[relin|galois]_keys_save` and `Encryptor::encrypt_[zero_]symmetric_save` functions.
Specifically, these functions have been removed and replaced with overloads of `KeyGenerator::[relin|galois]_keys` and `Encryptor::encrypt_[zero_]symmetric` that return `Serializable` objects.
The `KeyGenerator::[relin|galois]_keys` methods in release 3.4 are renamed to `KeyGenerator::[relin|galois]_keys_local`.
The `Serializable` objects cannot be used directly by the API, and are only intended to be serialized, which activates the compression functionalities introduced earlier in release 3.4.
- `SmallModulus` class is renamed to `Modulus`, and is relocated to [native/src/seal/modulus.h](native/src/seal/modulus.h).
- `*coeff_mod_count*` methods are renamed to `*coeff_modulus_size*`, which applies to many classes.
- `parameter_error_name` and `parameter_error_message` methods are added to `EncryptionParameterQualifiers` and `SEALContext` classes to explain why an `EncryptionParameters` object is invalid.
- The data members and layout of `Serialization::SEALHeader` have changed.

The following changes are specific to C++:

- New bounds in [native/src/seal/util/defines.h](native/src/seal/util/defines.h):
  - `SEAL_POLY_MOD_DEGREE_MAX` is increased to 131072; values bigger than 32768 require the security check to be disabled by passing `sec_level_type::none` to `SEALContext::Create`.
  - `SEAL_COEFF_MOD_COUNT_MAX` is increased to 64.
  - `SEAL_MOD_BIT_COUNT_MAX` and `SEAL_MOD_BIT_COUNT_MIN` are added and set to 61 and 2, respectively.
  - `SEAL_INTERNAL_MOD_BIT_COUNT` is added and set to 61.
- `EncryptionParameterQualifiers` now has an error code `parameter_error` that interprets the reason why an `EncryptionParameter` object is invalid.
- `bool parameters_set()` is added to replace the previous `bool parameters_set` member.

The following changes are specific to .NET:

- Version numbers are retrievable in .NET through `SEALVersion` class.

### Other Changes

- Releases are now listed on [releases page](https://github.com/microsoft/SEAL/releases).
- The native library can serialize (save and load) objects larger than 4 GB.
Please be aware that compressed serialization requires an additional temporary buffer roughly the size of the object to be allocated, and the streambuffer for the output stream may consume some non-trivial amount of memory as well.
In the .NET library, objects are limited to 2 GB, and loading an object larger than 2 GB will throw an exception.
[(Issue 142)](https://github.com/microsoft/SEAL/issues/142)
- Larger-than-suggested parameters are supported for expert users.
To enable that, please adjust `SEAL_POLY_MOD_DEGREE_MAX` and `SEAL_COEFF_MOD_COUNT_MAX` in [native/src/seal/util/defines.h](native/src/seal/util/defines.h).
([Issue 150](https://github.com/microsoft/SEAL/issues/150),
[Issue 84](https://github.com/microsoft/SEAL/issues/84))
- Serialization now clearly indicates an insufficient buffer size error.
[(Issue 117)](https://github.com/microsoft/SEAL/issues/117)
- Unsupported compression mode now throws `std::invalid_argument` (native) or `ArgumentException` (.NET).
- There is now a `.clang-format` for automated formatting of C++ (`.cpp` and `.h`) files.
Execute `tools/scripts/clang-format-all.sh` for easy formatting (UNIX-like systems only).
This is compatible with clang-format-9 and above.
Formatting for C# is not yet supported.
[(Issue 93)](https://github.com/microsoft/SEAL/issues/93)
- The C export library previously in `dotnet/native/` is moved to [native/src/seal/c/](native/src/seal/c/) and renamed to SEAL_C to support building of wrapper libraries in languages like .NET, Java, Python, etc.
- The .NET wrapper library targets .NET Standard 2.0, but the .NET example and test projects use C# 8.0 and require .NET Core 3.x. Therefore, Visual Studio 2017 is no longer supported for building the .NET example and test projects.
- Fixed issue when compiling in FreeBSD.
([PR 113](https://github.com/microsoft/SEAL/pull/113))
- A [bug](https://eprint.iacr.org/2019/1266) in the [[BEHZ16]](https://eprint.iacr.org/2016/510)-style RNS operations is fixed; proper unit tests are added.
- Performance of methods in `Evaluator` are in general improved.
([PR 148](https://github.com/microsoft/SEAL/pull/148))
This is compiler-dependent, however, and currently Clang seems to produce the fastest running code for Microsoft SEAL.

### File Changes

Renamed files and directories:

- [dotnet/examples/7_Performance.cs](dotnet/examples/7_Performance.cs) was previously `dotnet/examples/6_Performance.cs`
- [native/examples/7_performance.cpp](native/examples/7_performance.cpp) was previously `native/examples/6_performance.cpp`
- [native/src/seal/c/](native/src/seal/c/) was previously `dotnet/native/sealnet`.
- [native/src/seal/util/ntt.h](native/src/seal/util/ntt.h) was previously `native/src/seal/util/smallntt.h`.
- [native/src/seal/util/ntt.cpp](native/src/seal/util/ntt.cpp) was previously `native/src/seal/util/smallntt.cpp`.
- [native/tests/seal/util/ntt.cpp](native/tests/seal/util/ntt.cpp) was previously `native/tests/seal/util/smallntt.cpp`.

New files:

- [android/](android/)
- [dotnet/examples/6_Serialization.cs](dotnet/examples/6_Serialization.cs)
- [dotnet/src/Serializable.cs](dotnet/src/Serializable.cs)
- [dotnet/src/Version.cs](dotnet/src/Version.cs)
- [dotnet/tests/SerializationTests.cs](dotnet/tests/SerializationTests.cs)
- [native/examples/6_serialization.cpp](native/examples/6_serialization.cpp)
- [native/src/seal/c/version.h](native/src/seal/c/version.h)
- [native/src/seal/c/version.cpp](native/src/seal/c/version.cpp)
- [native/src/seal/util/galois.h](native/src/seal/util/galois.h)
- [native/src/seal/util/galois.cpp](native/src/seal/util/galois.cpp)
- [native/src/seal/util/hash.cpp](native/src/seal/util/hash.cpp)
- [native/src/seal/util/iterator.h](native/src/seal/util/iterator.h)
- [native/src/seal/util/rns.h](native/src/seal/util/rns.h)
- [native/src/seal/util/rns.cpp](native/src/seal/util/rns.cpp)
- [native/src/seal/util/streambuf.h](native/src/seal/util/streambuf.h)
- [native/src/seal/util/streambuf.cpp](native/src/seal/util/streambuf.cpp)
- [native/src/seal/serializable.h](native/src/seal/serializable.h)
- [native/tests/seal/util/iterator.cpp](native/tests/seal/util/iterator.cpp)
- [native/tests/seal/util/galois.cpp](native/tests/seal/util/galois.cpp)
- [native/tests/seal/util/rns.cpp](native/tests/seal/util/rns.cpp)

Removed files:

- `dotnet/src/SmallModulus.cs` is merged to [dotnet/src/ModulusTests.cs](dotnet/src/Modulus.cs).
- `dotnet/tests/SmallModulusTests.cs` is merged to [dotnet/tests/ModulusTests.cs](dotnet/tests/ModulusTests.cs).
- `native/src/seal/util/baseconverter.h`
- `native/src/seal/util/baseconverter.cpp`
- `native/src/seal/smallmodulus.h` is merged to [native/src/seal/modulus.h](native/src/seal/modulus.h).
- `native/src/seal/smallmodulus.cpp` is merged to [native/src/seal/modulus.cpp](native/src/seal/modulus.cpp).
- `native/src/seal/c/smallmodulus.h` is merged to [native/src/seal/c/modulus.h](native/src/seal/c/modulus.h).
- `native/src/seal/c/smallmodulus.cpp` is merged to [native/src/seal/c/modulus.cpp](native/src/seal/c/modulus.cpp).
- `native/tests/seal/smallmodulus.cpp` is merged to [native/tests/seal/modulus.cpp](native/tests/seal/modulus.cpp).
- `native/tests/seal/util/baseconverter.cpp`

## Version 3.4.5

- Fixed a concurrency issue in SEALNet: the `unordered_map` storing `SEALContext` pointers was not locked appropriately on construction and destruction of new `SEALContext` objects.
- Fixed a few typos in examples ([PR 71](https://github.com/microsoft/SEAL/pull/71)).
- Added include guard to config.h.in.

## Version 3.4.4

- Fixed issues with `SEALNet.targets` file and `SEALNet.nuspec.in`.
- Updated `README.md` with information about existing multi-platform [NuGet package](https://www.nuget.org/packages/Microsoft.Research.SEALNet).

## Version 3.4.3

- Fixed bug in .NET serialization code where an incorrect number of bytes was written when using ZLIB compression.
- Fixed an issue with .NET functions `Encryptor.EncryptSymmetric...`, where asymmetric encryption was done instead of symmetric encryption.
- Prevented `KeyGenerator::galois_keys` and `KeyGenerator::relin_keys` from being called when the encryption parameters do not support keyswitching.
- Fixed a bug in `Decryptor::invariant_noise_budget` where the computed noise budget was `log(plain_modulus)` bits smaller than it was supposed to be.
- Removed support for Microsoft GSL `gsl::multi_span`, as it was recently deprecated in GSL.

## Version 3.4.2

- Fixed bug reported in [Issue 66](https://github.com/microsoft/SEAL/issues/66) on GitHub.
- CMake does version matching now (correctly) only on major and minor version, not patch version, so writing `find_package(SEAL 3.4)` works correctly and selects the newest version `3.4.x` it can find.

## Version 3.4.1

This patch fixes a few issues with ZLIB support on Windows.
Specifically,

- Fixed a mistake in `native/src/CMakeConfig.cmd` where the CMake library search path
suffix was incorrect.
- Switched to using a static version of ZLIB on Windows.
- Corrected instructions in [README.md](README.md) for enabling ZLIB support on Windows.

## Version 3.4.0

### New Features

- Microsoft SEAL can use [ZLIB](https://github.com/madler/zlib), a data compression library, to automatically compress data that is serialized. This applies to every serializable object in Microsoft SEAL.
This feature must be enabled by the user. See more explanation of the compression mechanism in [README.md](README.md#zlib).
Microsoft SEAL does not redistribute ZLIB.
- AES-128 is replaced with the BLAKE2 family of hash functions in the pseudorandom number generator, as BLAKE2 provides better cross-platform support.
Microsoft SEAL redistributes the [reference implementation of BLAKE2](https://github.com/BLAKE2/BLAKE2) with light modifications to silence some misleading warnings in Visual Studio.
The reference implementation of BLAKE2 is licensed under [CC0 1.0 Universal](https://github.com/BLAKE2/BLAKE2/blob/master/COPYING); see license boilerplates in files [native/src/seal/util/blake*](native/src/seal/util/).
- The serialization functionality has been completely rewritten to make it more safe and robust.
Every serialized Microsoft SEAL object starts with a 16-byte `Serialization::SEALHeader` struct, and then includes the data for the object member variables.
Every serializable object can now also be directly serialized into a memory buffer instead of a C++ stream.
This improves serialization for .NET and makes it much easier to wrap the serialization functionality in other languages, e.g., Java.
Unfortunately, old serialized Microsoft SEAL objects are incompatible with the new format.
- A ciphertext encrypted with a secret key, for example, a keyswitching key, has one component generated by the PRNG.
By using a seeded PRNG, this component can be replaced with the random seed used by the PRNG to reduce data size.
After transmitted to another party with Microsoft SEAL, the component can be restored (regenerated) with the same seed.
The security of using seeded PRNG is enhanced by switching to BLAKE2 hash function with a 512-bit seed.
- `Encryptor` now can be constructed with a secret key.
This enables symmetric key encryption which has methods that serialize ciphertexts (compressed with a seed) to a C++ stream or a memory buffer.
- The CMake system has been improved.
For example, multiple versions of Microsoft SEAL can now be installed on the same system easily, as the default installation directory and library filename now depend on the version of Microsoft SEAL.
Examples and unit tests can now be built without installing the library.
[README.md](README.md) has been updated to reflect these changes.
- `Encryptor::encrypt` operations in the BFV scheme are modified.
Each coefficient of a plaintext message is first multiplied with the ciphertext modulus, then divided by the plaintext modulus, and rounded to the nearest integer.
In comparison with the previous method, where each coefficient of a plaintext message is multiplied with the flooring of the coefficient modulus divided by the plaintext modulus, the new method reduces the noise introduced in encryption, increases a noise budget of a fresh encryption, slightly slows down encryption, and has no impact on the security at all.
- Merged [PR 62](https://github.com/microsoft/SEAL/pull/62) that uses a non-adjacent form (NAF) decomposition of random rotations to perform them in a minimal way from power-of-two rotations in both directions.
- This improves performance of random rotations.

### API Changes

#### C++ Native

In all classes with `save` and `load` methods:

- Replaced the old `save` with two new methods that saves to either a C++ stream or a memory buffer.
Optionally, a compression mode can be chosen when saving an object.
- Replaced the old `load` with two new methods that loads from either a C++ stream or a memory buffer.
- Added a method `save_size` to get an upper bound on the size of the object as if it was written to an output stream.
To save to a buffer, the user must ensure that the buffer has at least size equal to what the `save_size` member function returns.
- New `save` and `load` methods rely on the `Serialization` class declared in `serialization.h`.
This class unifies the serialization functionality for all serializable Microsoft SEAL classes.

In class `Ciphertext`:

- Added a method `int_array` for read-only access to the underlying `IntArray` object.
- Removed methods `uint64_count_capacity` and `uint64_count` that can now be accessed in a more descriptive manner through the `int_array` return value.

In class `CKKSEncoder`: added support for `gsl::span` type of input.

In class `SEALContext::ContextData`: added method `coeff_mod_plain_modulus` for read-only access to the non-RNS version of `upper_half_increment`.

In class `EncryptionParameters`: an `EncryptionParameters` object can be constructed without `scheme_type` which by default is set to `scheme_type::none`.

In class `Encryptor`:

- An `Encryptor` object can now be constructed with a secret key to enable symmetric key encryption.
- Added methods `encrypt_symmetric` and `encrypt_zero_symmetric` that generate a `Ciphertext` using the secret key.
- Added methods `encrypt_symmetric_save` and `encrypt_zero_symmetric_save` that directly serialize the resulting `Ciphertext` to a C++ stream or a memory buffer.
The resulting `Ciphertext` no long exists after serilization.
In these methods, the second polynomial of a ciphertext is generated by the PRNG and is replaced with the random seed used.

In class `KeyGenerator`:

- Added methods `relin_keys_save` and `galois_keys_save` that generate and directly serialize keys to a C++ stream or a memory buffer.
The resulting keys no long exist after serilization.
In these methods, half of the polynomials in keys are generated by the PRNG and is replaced with the random seed used.
- Methods `galois_keys` and `galois_keys_save` throw an exception if `EncryptionParameters` do not support batching in the BFV scheme.

In class `Plaintext`: added a method `int_array` for read-only access to the underlying `IntArray` object.

In class `UniformRandomGenerator` and `UniformRandomGeneratorFactory`: redesigned for users to implement their own random number generators more easily.

In file `valcheck.h`: validity checks are partitioned into finer methods; the `is_valid_for(...)` functions will validate all aspects fo the Microsoft SEAL ojects.

New classes `BlakePRNG` and `BlakePRNGFactory`: uses Blake2 family of hash functions for PRNG.

New class `Serialization`:

- Gives a uniform serialization in Microsoft SEAL to save objects to a C++ stream or a memory buffer.
- Can be configured to use ZLIB compression.

New files:

- [native/src/seal/util/rlwe.h](native/src/seal/util/rlwe.h)
- [native/src/seal/util/blake2.h](native/src/seal/util/blake2.h)
- [native/src/seal/util/blake2-impl.h](native/src/seal/util/blake2-impl.h)
- [native/src/seal/util/blake2b.c](native/src/seal/util/blake2b.c)
- [native/src/seal/util/blake2xb.c](native/src/seal/util/blake2xb.c)
- [native/src/seal/util/croots.cpp](native/src/seal/util/croots.cpp)
- [native/src/seal/util/croots.h](native/src/seal/util/croots.h)
- [native/src/seal/util/scalingvariant.cpp](native/src/seal/util/scalingvariant.cpp)
- [native/src/seal/util/scalingvariant.h](native/src/seal/util/scalingvariant.h)
- [native/src/seal/util/ztools.cpp](native/src/seal/util/ztools.cpp)
- [native/src/seal/util/ztools.h](native/src/seal/util/ztools.h)
- [native/src/seal/serialization.cpp](native/src/seal/serialization.cpp)
- [native/src/seal/serialization.h](native/src/seal/serialization.h)
- [native/tests/seal/serialization.cpp](native/tests/seal/serialization.cpp)
- [dotnet/native/sealnet/serialization_wrapper.cpp](dotnet/native/sealnet/serialization_wrapper.cpp)
- [dotnet/native/sealnet/serialization_wrapper.h](dotnet/native/sealnet/serialization_wrapper.h)

Removed files:

- [native/src/seal/util/hash.cpp](native/src/seal/util/hash.cpp)

#### .NET

API changes are mostly identical in terms of functionality to those in C++ native, except only the `IsValidFor` variant of the validity check functions is available in .NET, the more granular checks are not exposed.

New files:

- [dotnet/src/Serialization.cs](dotnet/src/Serialization.cs)

### Minor Bug and Typo Fixes

- Function `encrypt_zero_asymmetric` in [native/src/seal/util/rlwe.h](native/src/seal/util/rlwe.h) handles the condition `is_ntt_form == false` correctly.
- Invariant noise calculation in BFV is now correct when the plaintext modulus is large and ciphertexts are fresh (reported in [issue 59](https://github.com/microsoft/SEAL/issues/59)).
- Fixed comments in [native/src/seal/util/smallntt.cpp](native/src/seal/util/smallntt.cpp) as reported in [issue 56](https://github.com/microsoft/SEAL/issues/56).
- Fixed an error in examples as reported in [issue 61](https://github.com/microsoft/SEAL/issues/61).
- `GaloisKeys` can no longer be created with encryption parameters that do not support batching.
- Security issues in deserialization were resolved.

## Version 3.3.2 (patch)

### Minor Bug and Typo Fixes

- Switched to using RNS rounding instead of RNS flooring to fix the CKKS
accuracy issue reported in [issue 52](https://github.com/microsoft/SEAL/issues/52).
- Added support for QUIET option in CMake (`find_package(seal QUIET)`).
- Using `[[nodiscard]]` attribute when compiling as C++17.
- Fixed a bug in `Evaluator::multiply_many` where the input vector was changed.

## Version 3.3.1 (patch)

### Minor Bug and Typo Fixes

- A bug was fixed that introduced significant extra inaccuracy in CKKS when compiled on Linux, at least with some versions of glibc; Windows and macOS were not affected.
- A bug was fixed where, on 32-bit platforms, some versions of GCC resolved the util::reverse_bits function to the incorrect overload.

## Version 3.3.0

### New Features

In this version, we have significantly improved the usability of the CKKS scheme in Microsoft SEAL and many of these improvements apply to the BFV scheme as well.
Homomorphic operations that are based on key switching, i.e., relinearization and rotation, do not consume any noise budget (BFV) or impact accuracy (CKKS).
The implementations of these operations are significantly simplified and unified, and no longer use bit decomposition, so decomposition bit count is gone.
Moreover, fresh ciphertexts now have lower noise.
These changes have an effect on the API and it will be especially worthwhile for users of older versions of the library to study the examples and comments in [native/examples/3_levels.cpp](native/examples/3_levels.cpp) (C++) or [dotnet/examples/3_Levels.cs](dotnet/examples/3_Levels.cs) (C#).

The setup of `EncryptionParameters` has been made both easier and safer (see [API Changes](#api-changes) below).

The examples in [native/examples/](native/examples/) and [dotnet/examples/](dotnet/examples/) have been redesigned to better teach the multiple technical concepts required to use Microsoft SEAL correctly and efficiently, and more compactly demonstrate the API.

### API Changes

Deleted header files:

- `native/defaultparameters.h`

New header files:

- [native/src/seal/kswitchkeys.h](native/src/seal/kswitchkeys.h): new base class for `RelinKeys` and `GaloisKeys`)
- [native/src/seal/modulus.h](native/src/seal/modulus.h): static helper functions for parameter selection
- [native/src/seal/valcheck.h](native/src/seal/valcheck.h): object validity check functionality
- [native/src/seal/util/rlwe.h](native/src/seal/util/rlwe.h)

In class `SEALContext`:

- Replaced `context_data(parms_id_type)` with `get_context_data(parms_id_type)`.
- Removed `context_data()`.
- Added `key_context_data()`, `key_parms_id()`, `first_context_data()`, and `last_context_data()`.
- Added `using_keyswitching()` that indicates whether key switching is supported in this `SEALContext`.
- `Create(...)` in C++, and constructor in C#, now accepts an optional security level based on [HomomorphicEncryption.org](https://HomomorphicEncryption.org) security standard, causing it to enforce the specified security level.
By default a 128-bit security level is used.
- Added `prev_context_data()` method to class `ContextData` (doubly linked modulus switching chain).
- In C# `SEALContext` now has a public constructor.

Parameter selection:

- Removed the `DefaultParams` class.
- Default `coeff_modulus` for the BFV scheme are now accessed through the function `CoeffModulus::BFVDefault(...)`.
These moduli are not recommended for the CKKS scheme.
- Customized `coeff_modulus` for the CKKS scheme can be created using `CoeffModulus::Create(...)` which takes the `poly_modulus_degree` and a vector of bit-lengths of the prime factors as arguments.
It samples suitable primes close to 2^bit_length and returns a vector of `SmallModulus` elements.
- `PlainModulus::Batching(...)` can be used to sample a prime for `plain_modulus` that supports `BatchEncoder` for the BFV scheme.

Other important changes:

- Removed `size_capacity` function and data members from `Ciphertext` class.
- Moved all validation methods such as `is_valid_for` and `is_metadata_valid_for` to `valcheck.h`.
- Removed argument `decomposition_bit_count` from methods `relin_keys(...)` and `galois_keys(...)` in class `KeyGenerator`.
- It is no longer possible to create more than one relinearization key.
This is to simplify the API and reduce confusion. We have never seen a real use-case where more relinearization keys would be a good idea.
- Added methods to generate an encryption of zero to `Encryptor`.
- Added comparison methods and primality check for `SmallModulus`.
- Classes `RelinKeys` and `GaloisKeys` are now derived from a common base class `KSwitchKeys`.
- GoogleTest framework is now included as a Git submodule.
- Numerous bugs have been fixed, particularly in the .NET wrappers.

## Version 3.2
