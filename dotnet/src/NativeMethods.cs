// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Microsoft.Research.SEAL
{
    // Each function checks the HRESULT of its import explicitly, because Mono ignores PreserveSig = false.
    [Guid("A7AAD62F-3A48-4188-B6C3-523C294CFDAD")]
    static class NativeMethods
    {
#if IOS
        private const string sealc = "__Internal";
#else
        private const string sealc = "sealc";
#endif

#region Version methods

        internal static void Version_Major(out byte value)
        {
            [DllImport(sealc, EntryPoint = nameof(Version_Major))]
            static extern int Import(out byte value);
            Marshal.ThrowExceptionForHR(Import(out value));
        }

        internal static void Version_Minor(out byte value)
        {
            [DllImport(sealc, EntryPoint = nameof(Version_Minor))]
            static extern int Import(out byte value);
            Marshal.ThrowExceptionForHR(Import(out value));
        }

        internal static void Version_Patch(out byte value)
        {
            [DllImport(sealc, EntryPoint = nameof(Version_Patch))]
            static extern int Import(out byte value);
            Marshal.ThrowExceptionForHR(Import(out value));
        }

#endregion

#region EncryptionParameterQualifiers methods

        internal static void EPQ_Create(IntPtr copy, out IntPtr epq)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_Create))]
            static extern int Import(IntPtr copy, out IntPtr epq);
            Marshal.ThrowExceptionForHR(Import(copy, out epq));
        }

        internal static void EPQ_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void EPQ_ParametersSet(IntPtr thisptr, out bool parametersSet)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_ParametersSet))]
            static extern int Import(IntPtr thisptr, out bool parametersSet);
            Marshal.ThrowExceptionForHR(Import(thisptr, out parametersSet));
        }

        internal static void EPQ_UsingFFT(IntPtr thisptr, out bool usingFFT)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_UsingFFT))]
            static extern int Import(IntPtr thisptr, out bool usingFFT);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingFFT));
        }

        internal static void EPQ_UsingNTT(IntPtr thisptr, out bool usingNTT)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_UsingNTT))]
            static extern int Import(IntPtr thisptr, out bool usingNTT);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingNTT));
        }

        internal static void EPQ_UsingBatching(IntPtr thisptr, out bool usingBatching)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_UsingBatching))]
            static extern int Import(IntPtr thisptr, out bool usingBatching);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingBatching));
        }

        internal static void EPQ_UsingFastPlainLift(IntPtr thisptr, out bool usingFastPlainLift)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_UsingFastPlainLift))]
            static extern int Import(IntPtr thisptr, out bool usingFastPlainLift);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingFastPlainLift));
        }

        internal static void EPQ_UsingDescendingModulusChain(IntPtr thisptr, out bool usingDescendingModulusChain)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_UsingDescendingModulusChain))]
            static extern int Import(IntPtr thisptr, out bool usingDescendingModulusChain);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingDescendingModulusChain));
        }

        internal static void EPQ_SecLevel(IntPtr thisptr, out int secLevel)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_SecLevel))]
            static extern int Import(IntPtr thisptr, out int secLevel);
            Marshal.ThrowExceptionForHR(Import(thisptr, out secLevel));
        }

        internal static void EPQ_ParameterErrorName(IntPtr thisptr, StringBuilder outstr, ref ulong length)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_ParameterErrorName), CharSet = CharSet.Ansi)]
            static extern int Import(IntPtr thisptr, StringBuilder outstr, ref ulong length);
            Marshal.ThrowExceptionForHR(Import(thisptr, outstr, ref length));
        }

        internal static void EPQ_ParameterErrorMessage(IntPtr thisptr, StringBuilder outstr, ref ulong length)
        {
            [DllImport(sealc, EntryPoint = nameof(EPQ_ParameterErrorMessage), CharSet = CharSet.Ansi)]
            static extern int Import(IntPtr thisptr, StringBuilder outstr, ref ulong length);
            Marshal.ThrowExceptionForHR(Import(thisptr, outstr, ref length));
        }

#endregion

#region Modulus methods

        internal static void Modulus_Create(ulong value, out IntPtr smallModulus)
        {
            [DllImport(sealc, EntryPoint = "Modulus_Create1")]
            static extern int Import(ulong value, out IntPtr smallModulus);
            Marshal.ThrowExceptionForHR(Import(value, out smallModulus));
        }

        internal static void Modulus_Create(IntPtr copy, out IntPtr smallModulus)
        {
            [DllImport(sealc, EntryPoint = "Modulus_Create2")]
            static extern int Import(IntPtr copy, out IntPtr smallModulus);
            Marshal.ThrowExceptionForHR(Import(copy, out smallModulus));
        }

        internal static void Modulus_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Modulus_IsZero(IntPtr thisptr, out bool isZero)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_IsZero))]
            static extern int Import(IntPtr thisptr, out bool isZero);
            Marshal.ThrowExceptionForHR(Import(thisptr, out isZero));
        }

        internal static void Modulus_IsPrime(IntPtr thisptr, out bool isPrime)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_IsPrime))]
            static extern int Import(IntPtr thisptr, out bool isPrime);
            Marshal.ThrowExceptionForHR(Import(thisptr, out isPrime));
        }

        internal static void Modulus_Value(IntPtr thisptr, out ulong value)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_Value))]
            static extern int Import(IntPtr thisptr, out ulong value);
            Marshal.ThrowExceptionForHR(Import(thisptr, out value));
        }

        internal static void Modulus_BitCount(IntPtr thisptr, out int bitCount)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_BitCount))]
            static extern int Import(IntPtr thisptr, out int bitCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out bitCount));
        }

        internal static void Modulus_UInt64Count(IntPtr thisptr, out ulong uint64Count)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_UInt64Count))]
            static extern int Import(IntPtr thisptr, out ulong uint64Count);
            Marshal.ThrowExceptionForHR(Import(thisptr, out uint64Count));
        }

        internal static void Modulus_Set(IntPtr thisptr, IntPtr assign)
        {
            [DllImport(sealc, EntryPoint = "Modulus_Set1")]
            static extern int Import(IntPtr thisptr, IntPtr assign);
            Marshal.ThrowExceptionForHR(Import(thisptr, assign));
        }

        internal static void Modulus_Set(IntPtr thisptr, ulong value)
        {
            [DllImport(sealc, EntryPoint = "Modulus_Set2")]
            static extern int Import(IntPtr thisptr, ulong value);
            Marshal.ThrowExceptionForHR(Import(thisptr, value));
        }

        internal static void Modulus_ConstRatio(IntPtr thisptr, ulong length, ulong[] ratio)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_ConstRatio))]
            static extern int Import(IntPtr thisptr, ulong length, [MarshalAs(UnmanagedType.LPArray)] ulong[] ratio);
            Marshal.ThrowExceptionForHR(Import(thisptr, length, ratio));
        }

        internal static void Modulus_Equals(IntPtr thisptr, IntPtr other, out bool result)
        {
            [DllImport(sealc, EntryPoint = "Modulus_Equals1")]
            static extern int Import(IntPtr thisptr, IntPtr other, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, other, out result));
        }

        internal static void Modulus_Equals(IntPtr thisptr, ulong other, out bool result)
        {
            [DllImport(sealc, EntryPoint = "Modulus_Equals2")]
            static extern int Import(IntPtr thisptr, ulong other, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, other, out result));
        }

        internal static void Modulus_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void Modulus_Save(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void Modulus_Load(IntPtr thisptr, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_Load))]
            static extern int Import(IntPtr thisptr, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, inptr, size, out inBytes));
        }

        internal static void Modulus_Reduce(IntPtr thisptr, ulong value, out ulong result)
        {
            [DllImport(sealc, EntryPoint = nameof(Modulus_Reduce))]
            static extern int Import(IntPtr thisptr, ulong value, out ulong result);
            Marshal.ThrowExceptionForHR(Import(thisptr, value, out result));
        }

#endregion

#region EncryptionParameters methods

        internal static void EncParams_Create(byte scheme, out IntPtr encParams)
        {
            [DllImport(sealc, EntryPoint = "EncParams_Create1")]
            static extern int Import(byte scheme, out IntPtr encParams);
            Marshal.ThrowExceptionForHR(Import(scheme, out encParams));
        }

        internal static void EncParams_Create(IntPtr copy, out IntPtr encParams)
        {
            [DllImport(sealc, EntryPoint = "EncParams_Create2")]
            static extern int Import(IntPtr copy, out IntPtr encParams);
            Marshal.ThrowExceptionForHR(Import(copy, out encParams));
        }

        internal static void EncParams_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void EncParams_Set(IntPtr thisptr, IntPtr assign)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_Set))]
            static extern int Import(IntPtr thisptr, IntPtr assign);
            Marshal.ThrowExceptionForHR(Import(thisptr, assign));
        }

        internal static void EncParams_GetPolyModulusDegree(IntPtr thisptr, out ulong polyModulusDegree)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_GetPolyModulusDegree))]
            static extern int Import(IntPtr thisptr, out ulong polyModulusDegree);
            Marshal.ThrowExceptionForHR(Import(thisptr, out polyModulusDegree));
        }

        internal static void EncParams_SetPolyModulusDegree(IntPtr thisptr, ulong polyModulusDegree)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_SetPolyModulusDegree))]
            static extern int Import(IntPtr thisptr, ulong polyModulusDegree);
            Marshal.ThrowExceptionForHR(Import(thisptr, polyModulusDegree));
        }

        internal static void EncParams_GetCoeffModulus(IntPtr thisptr, ref ulong length, IntPtr[] coeffs)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_GetCoeffModulus))]
            static extern int Import(
                IntPtr thisptr, ref ulong length, [MarshalAs(UnmanagedType.LPArray)] IntPtr[] coeffs);
            Marshal.ThrowExceptionForHR(Import(thisptr, ref length, coeffs));
        }

        internal static void EncParams_SetCoeffModulus(IntPtr thisptr, ulong length, IntPtr[] coeffs)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_SetCoeffModulus))]
            static extern int Import(IntPtr thisptr, ulong length, [MarshalAs(UnmanagedType.LPArray)] IntPtr[] coeffs);
            Marshal.ThrowExceptionForHR(Import(thisptr, length, coeffs));
        }

        internal static void EncParams_GetScheme(IntPtr thisptr, out byte scheme)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_GetScheme))]
            static extern int Import(IntPtr thisptr, out byte scheme);
            Marshal.ThrowExceptionForHR(Import(thisptr, out scheme));
        }

        internal static void EncParams_GetParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_GetParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void EncParams_GetPlainModulus(IntPtr thisptr, out IntPtr plainModulus)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_GetPlainModulus))]
            static extern int Import(IntPtr thisptr, out IntPtr plainModulus);
            Marshal.ThrowExceptionForHR(Import(thisptr, out plainModulus));
        }

        internal static void EncParams_SetPlainModulus(IntPtr thisptr, IntPtr plainModulus)
        {
            [DllImport(sealc, EntryPoint = "EncParams_SetPlainModulus1")]
            static extern int Import(IntPtr thisptr, IntPtr plainModulus);
            Marshal.ThrowExceptionForHR(Import(thisptr, plainModulus));
        }

        internal static void EncParams_SetPlainModulus(IntPtr thisptr, ulong plainModulus)
        {
            [DllImport(sealc, EntryPoint = "EncParams_SetPlainModulus2")]
            static extern int Import(IntPtr thisptr, ulong plainModulus);
            Marshal.ThrowExceptionForHR(Import(thisptr, plainModulus));
        }

        internal static void EncParams_Equals(IntPtr thisptr, IntPtr otherptr, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_Equals))]
            static extern int Import(IntPtr thisptr, IntPtr otherptr, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, otherptr, out result));
        }

        internal static void EncParams_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void EncParams_Save(
            IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void EncParams_Load(IntPtr thisptr, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(EncParams_Load))]
            static extern int Import(IntPtr thisptr, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, inptr, size, out inBytes));
        }

#endregion

#region CoeffModulus methods

        internal static void CoeffModulus_MaxBitCount(ulong polyModulusDegree, int secLevel, out int bitCount)
        {
            [DllImport(sealc, EntryPoint = nameof(CoeffModulus_MaxBitCount))]
            static extern int Import(ulong polyModulusDegree, int secLevel, out int bitCount);
            Marshal.ThrowExceptionForHR(Import(polyModulusDegree, secLevel, out bitCount));
        }

        internal static void CoeffModulus_BFVDefault(
            ulong polyModulusDegree, int secLevel, ref ulong length, IntPtr[] coeffArray)
        {
            [DllImport(sealc, EntryPoint = nameof(CoeffModulus_BFVDefault))]
            static extern int Import(
                ulong polyModulusDegree, int secLevel, ref ulong length,
                [MarshalAs(UnmanagedType.LPArray)] IntPtr[] coeffArray);
            Marshal.ThrowExceptionForHR(Import(polyModulusDegree, secLevel, ref length, coeffArray));
        }

        internal static void CoeffModulus_Create(
            ulong polyModulusDegree, ulong length, int[] bitSizes, IntPtr[] coeffArray)
        {
            [DllImport(sealc, EntryPoint = "CoeffModulus_Create1")]
            static extern int Import(
                ulong polyModulusDegree, ulong length, int[] bitSizes,
                [MarshalAs(UnmanagedType.LPArray)] IntPtr[] coeffArray);
            Marshal.ThrowExceptionForHR(Import(polyModulusDegree, length, bitSizes, coeffArray));
        }

        internal static void CoeffModulus_Create(
            ulong polyModulusDegree, ulong length, int[] bitSizes, IntPtr plainModulus, IntPtr[] coeffArray)
        {
            [DllImport(sealc, EntryPoint = "CoeffModulus_Create2")]
            static extern int Import(
                ulong polyModulusDegree, ulong length, int[] bitSizes, IntPtr plainModulus,
                [MarshalAs(UnmanagedType.LPArray)] IntPtr[] coeffArray);
            Marshal.ThrowExceptionForHR(Import(polyModulusDegree, length, bitSizes, plainModulus, coeffArray));
        }

#endregion

#region SEALContext methods

        internal static void SEALContext_Create(
            IntPtr encryptionParams, bool expandModChain, int secLevel, out IntPtr context)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_Create))]
            static extern int Import(IntPtr encryptionParams, bool expandModChain, int secLevel, out IntPtr context);
            Marshal.ThrowExceptionForHR(Import(encryptionParams, expandModChain, secLevel, out context));
        }

        internal static void SEALContext_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void SEALContext_KeyParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_KeyParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void SEALContext_FirstParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_FirstParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void SEALContext_LastParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_LastParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void SEALContext_ParametersSet(IntPtr thisptr, out bool paramsSet)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_ParametersSet))]
            static extern int Import(IntPtr thisptr, out bool paramsSet);
            Marshal.ThrowExceptionForHR(Import(thisptr, out paramsSet));
        }

        internal static void SEALContext_ParameterErrorName(IntPtr thisptr, StringBuilder outstr, ref ulong length)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_ParameterErrorName), CharSet = CharSet.Ansi)]
            static extern int Import(IntPtr thisptr, StringBuilder outstr, ref ulong length);
            Marshal.ThrowExceptionForHR(Import(thisptr, outstr, ref length));
        }

        internal static void SEALContext_ParameterErrorMessage(IntPtr thisptr, StringBuilder outstr, ref ulong length)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_ParameterErrorMessage), CharSet = CharSet.Ansi)]
            static extern int Import(IntPtr thisptr, StringBuilder outstr, ref ulong length);
            Marshal.ThrowExceptionForHR(Import(thisptr, outstr, ref length));
        }

        internal static void SEALContext_KeyContextData(IntPtr thisptr, out IntPtr contextData)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_KeyContextData))]
            static extern int Import(IntPtr thisptr, out IntPtr contextData);
            Marshal.ThrowExceptionForHR(Import(thisptr, out contextData));
        }

        internal static void SEALContext_FirstContextData(IntPtr thisptr, out IntPtr contextData)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_FirstContextData))]
            static extern int Import(IntPtr thisptr, out IntPtr contextData);
            Marshal.ThrowExceptionForHR(Import(thisptr, out contextData));
        }

        internal static void SEALContext_LastContextData(IntPtr thisptr, out IntPtr contextData)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_LastContextData))]
            static extern int Import(IntPtr thisptr, out IntPtr contextData);
            Marshal.ThrowExceptionForHR(Import(thisptr, out contextData));
        }

        internal static void SEALContext_GetContextData(IntPtr thisptr, ulong[] parmsId, out IntPtr contextData)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_GetContextData))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId, out IntPtr contextData);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId, out contextData));
        }

        internal static void SEALContext_UsingKeyswitching(IntPtr thisptr, out bool usingKeySwitching)
        {
            [DllImport(sealc, EntryPoint = nameof(SEALContext_UsingKeyswitching))]
            static extern int Import(IntPtr thisptr, out bool usingKeySwitching);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingKeySwitching));
        }

#endregion

#region ContextData methods

        internal static void ContextData_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void ContextData_TotalCoeffModulus(IntPtr thisptr, ref ulong count, ulong[] totalCoeffModulus)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_TotalCoeffModulus))]
            static extern int Import(IntPtr thisptr, ref ulong count, ulong[] totalCoeffModulus);
            Marshal.ThrowExceptionForHR(Import(thisptr, ref count, totalCoeffModulus));
        }

        internal static void ContextData_TotalCoeffModulusBitCount(IntPtr thisptr, out int bitCount)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_TotalCoeffModulusBitCount))]
            static extern int Import(IntPtr thisptr, out int bitCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out bitCount));
        }

        internal static void ContextData_Parms(IntPtr thisptr, out IntPtr parms)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_Parms))]
            static extern int Import(IntPtr thisptr, out IntPtr parms);
            Marshal.ThrowExceptionForHR(Import(thisptr, out parms));
        }

        internal static void ContextData_Qualifiers(IntPtr thisptr, out IntPtr epq)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_Qualifiers))]
            static extern int Import(IntPtr thisptr, out IntPtr epq);
            Marshal.ThrowExceptionForHR(Import(thisptr, out epq));
        }

        internal static void ContextData_CoeffDivPlainModulus(IntPtr thisptr, ref ulong count, ulong[] coefDivPlainMod)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_CoeffDivPlainModulus))]
            static extern int Import(IntPtr thisptr, ref ulong count, ulong[] coefDivPlainMod);
            Marshal.ThrowExceptionForHR(Import(thisptr, ref count, coefDivPlainMod));
        }

        internal static void ContextData_PlainUpperHalfThreshold(IntPtr thisptr, out ulong puht)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_PlainUpperHalfThreshold))]
            static extern int Import(IntPtr thisptr, out ulong puht);
            Marshal.ThrowExceptionForHR(Import(thisptr, out puht));
        }

        internal static void ContextData_PlainUpperHalfIncrement(IntPtr thisptr, ref ulong count, ulong[] puhi)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_PlainUpperHalfIncrement))]
            static extern int Import(IntPtr thisptr, ref ulong count, ulong[] puhi);
            Marshal.ThrowExceptionForHR(Import(thisptr, ref count, puhi));
        }

        internal static void ContextData_UpperHalfThreshold(IntPtr thisptr, ref ulong count, ulong[] uht)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_UpperHalfThreshold))]
            static extern int Import(IntPtr thisptr, ref ulong count, ulong[] uht);
            Marshal.ThrowExceptionForHR(Import(thisptr, ref count, uht));
        }

        internal static void ContextData_UpperHalfIncrement(IntPtr thisptr, ref ulong count, ulong[] uhi)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_UpperHalfIncrement))]
            static extern int Import(IntPtr thisptr, ref ulong count, ulong[] uhi);
            Marshal.ThrowExceptionForHR(Import(thisptr, ref count, uhi));
        }

        internal static void ContextData_PrevContextData(IntPtr thisptr, out IntPtr prevContextData)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_PrevContextData))]
            static extern int Import(IntPtr thisptr, out IntPtr prevContextData);
            Marshal.ThrowExceptionForHR(Import(thisptr, out prevContextData));
        }

        internal static void ContextData_NextContextData(IntPtr thisptr, out IntPtr nextContextData)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_NextContextData))]
            static extern int Import(IntPtr thisptr, out IntPtr nextContextData);
            Marshal.ThrowExceptionForHR(Import(thisptr, out nextContextData));
        }

        internal static void ContextData_ChainIndex(IntPtr thisptr, out ulong index)
        {
            [DllImport(sealc, EntryPoint = nameof(ContextData_ChainIndex))]
            static extern int Import(IntPtr thisptr, out ulong index);
            Marshal.ThrowExceptionForHR(Import(thisptr, out index));
        }

#endregion

#region Evaluator methods

        internal static void Evaluator_Create(IntPtr sealContext, out IntPtr evaluator)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Create))]
            static extern int Import(IntPtr sealContext, out IntPtr evaluator);
            Marshal.ThrowExceptionForHR(Import(sealContext, out evaluator));
        }

        internal static void Evaluator_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Evaluator_Negate(IntPtr thisptr, IntPtr encrypted, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Negate))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destination));
        }

        internal static void Evaluator_Add(IntPtr thisptr, IntPtr encrypted1, IntPtr encrypted2, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Add))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted1, IntPtr encrypted2, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted1, encrypted2, destination));
        }

        internal static void Evaluator_AddMany(IntPtr thisptr, ulong count, IntPtr[] encrypteds, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_AddMany))]
            static extern int Import(IntPtr thisptr, ulong count, IntPtr[] encrypteds, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, encrypteds, destination));
        }

        internal static void Evaluator_AddPlain(IntPtr thisptr, IntPtr encrypted, IntPtr plain, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_AddPlain))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr plain, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, plain, destination));
        }

        internal static void Evaluator_Sub(IntPtr thisptr, IntPtr encrypted1, IntPtr encrypted2, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Sub))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted1, IntPtr encrypted2, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted1, encrypted2, destination));
        }

        internal static void Evaluator_SubPlain(IntPtr thisptr, IntPtr encrypted, IntPtr plain, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_SubPlain))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr plain, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, plain, destination));
        }

        internal static void Evaluator_Multiply(
            IntPtr thisptr, IntPtr encrypted1, IntPtr encrypted2, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Multiply))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted1, IntPtr encrypted2, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted1, encrypted2, destination, pool));
        }

        internal static void Evaluator_MultiplyMany(
            IntPtr thisptr, ulong count, IntPtr[] encrypteds, IntPtr relinKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_MultiplyMany))]
            static extern int Import(
                IntPtr thisptr, ulong count, IntPtr[] encrypteds, IntPtr relinKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, encrypteds, relinKeys, destination, pool));
        }

        internal static void Evaluator_MultiplyPlain(
            IntPtr thisptr, IntPtr encrypted, IntPtr plain, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_MultiplyPlain))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr plain, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, plain, destination, pool));
        }

        internal static void Evaluator_Square(IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Square))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destination, pool));
        }

        internal static void Evaluator_Relinearize(
            IntPtr thisptr, IntPtr encrypted, IntPtr relinKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Relinearize))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, IntPtr relinKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, relinKeys, destination, pool));
        }

        internal static void Evaluator_ModSwitchToNext(
            IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "Evaluator_ModSwitchToNext1")]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destination, pool));
        }

        internal static void Evaluator_ModSwitchTo(
            IntPtr thisptr, IntPtr encrypted, ulong[] parmsId, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "Evaluator_ModSwitchTo1")]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, ulong[] parmsId, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, parmsId, destination, pool));
        }

        internal static void Evaluator_ModSwitchToNext(IntPtr thisptr, IntPtr plain, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = "Evaluator_ModSwitchToNext2")]
            static extern int Import(IntPtr thisptr, IntPtr plain, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, destination));
        }

        internal static void Evaluator_ModSwitchTo(IntPtr thisptr, IntPtr plain, ulong[] parmsId, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = "Evaluator_ModSwitchTo2")]
            static extern int Import(IntPtr thisptr, IntPtr plain, ulong[] parmsId, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, parmsId, destination));
        }

        internal static void Evaluator_RescaleToNext(IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RescaleToNext))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destination, pool));
        }

        internal static void Evaluator_RescaleTo(
            IntPtr thisptr, IntPtr encrypted, ulong[] parmsId, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RescaleTo))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, ulong[] parmsId, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, parmsId, destination, pool));
        }

        internal static void Evaluator_ModReduceToNext(
            IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_ModReduceToNext))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destination, pool));
        }

        internal static void Evaluator_ModReduceTo(
            IntPtr thisptr, IntPtr encrypted, ulong[] parmsId, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_ModReduceTo))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, ulong[] parmsId, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, parmsId, destination, pool));
        }

        internal static void Evaluator_Exponentiate(
            IntPtr thisptr, IntPtr encrypted, ulong exponent, IntPtr relinKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_Exponentiate))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, ulong exponent, IntPtr relinKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, exponent, relinKeys, destination, pool));
        }

        internal static void Evaluator_TransformToNTT(
            IntPtr thisptr, IntPtr plain, ulong[] parmsId, IntPtr destinationNTT, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "Evaluator_TransformToNTT1")]
            static extern int Import(IntPtr thisptr, IntPtr plain, ulong[] parmsId, IntPtr destinationNTT, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, parmsId, destinationNTT, pool));
        }

        internal static void Evaluator_TransformToNTT(IntPtr thisptr, IntPtr encrypted, IntPtr destinationNTT)
        {
            [DllImport(sealc, EntryPoint = "Evaluator_TransformToNTT2")]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destinationNTT);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destinationNTT));
        }

        internal static void Evaluator_TransformFromNTT(IntPtr thisptr, IntPtr encryptedNTT, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_TransformFromNTT))]
            static extern int Import(IntPtr thisptr, IntPtr encryptedNTT, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encryptedNTT, destination));
        }

        internal static void Evaluator_ApplyGalois(
            IntPtr thisptr, IntPtr encrypted, uint galoisElt, IntPtr galoisKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_ApplyGalois))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, uint galoisElt, IntPtr galoisKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, galoisElt, galoisKeys, destination, pool));
        }

        internal static void Evaluator_RotateRows(
            IntPtr thisptr, IntPtr encrypted, int steps, IntPtr galoisKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RotateRows))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, int steps, IntPtr galoisKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, steps, galoisKeys, destination, pool));
        }

        internal static void Evaluator_RotateRowsMany(
            IntPtr thisptr, IntPtr encrypted, ulong count, int[] steps, IntPtr galoisKeys, IntPtr[] destinations,
            IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RotateRowsMany))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, ulong count, int[] steps, IntPtr galoisKeys, IntPtr[] destinations,
                IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, count, steps, galoisKeys, destinations, pool));
        }

        internal static void Evaluator_RotateColumns(
            IntPtr thisptr, IntPtr encrypted, IntPtr galoisKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RotateColumns))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, IntPtr galoisKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, galoisKeys, destination, pool));
        }

        internal static void Evaluator_RotateVector(
            IntPtr thisptr, IntPtr encrypted, int steps, IntPtr galoisKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RotateVector))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, int steps, IntPtr galoisKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, steps, galoisKeys, destination, pool));
        }

        internal static void Evaluator_RotateVectorMany(
            IntPtr thisptr, IntPtr encrypted, ulong count, int[] steps, IntPtr galoisKeys, IntPtr[] destinations,
            IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_RotateVectorMany))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, ulong count, int[] steps, IntPtr galoisKeys, IntPtr[] destinations,
                IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, count, steps, galoisKeys, destinations, pool));
        }

        internal static void Evaluator_ComplexConjugate(
            IntPtr thisptr, IntPtr encrypted, IntPtr galoisKeys, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_ComplexConjugate))]
            static extern int Import(
                IntPtr thisptr, IntPtr encrypted, IntPtr galoisKeys, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, galoisKeys, destination, pool));
        }

        internal static void Evaluator_ContextUsingKeyswitching(IntPtr thisptr, out bool usingKeySwitching)
        {
            [DllImport(sealc, EntryPoint = nameof(Evaluator_ContextUsingKeyswitching))]
            static extern int Import(IntPtr thisptr, out bool usingKeySwitching);
            Marshal.ThrowExceptionForHR(Import(thisptr, out usingKeySwitching));
        }

#endregion

#region Ciphertext methods

        internal static void Ciphertext_Create1(IntPtr pool, out IntPtr cipher)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Create1))]
            static extern int Import(IntPtr pool, out IntPtr cipher);
            Marshal.ThrowExceptionForHR(Import(pool, out cipher));
        }

        internal static void Ciphertext_Create2(IntPtr copy, out IntPtr cipher)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Create2))]
            static extern int Import(IntPtr copy, out IntPtr cipher);
            Marshal.ThrowExceptionForHR(Import(copy, out cipher));
        }

        internal static void Ciphertext_Create3(IntPtr context, IntPtr pool, out IntPtr cipher)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Create3))]
            static extern int Import(IntPtr context, IntPtr pool, out IntPtr cipher);
            Marshal.ThrowExceptionForHR(Import(context, pool, out cipher));
        }

        internal static void Ciphertext_Create4(IntPtr context, ulong[] parmsId, IntPtr pool, out IntPtr cipher)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Create4))]
            static extern int Import(IntPtr context, ulong[] parmsId, IntPtr pool, out IntPtr cipher);
            Marshal.ThrowExceptionForHR(Import(context, parmsId, pool, out cipher));
        }

        internal static void Ciphertext_Create5(
            IntPtr context, ulong[] parmsId, ulong capacity, IntPtr pool, out IntPtr cipher)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Create5))]
            static extern int Import(IntPtr context, ulong[] parmsId, ulong capacity, IntPtr pool, out IntPtr cipher);
            Marshal.ThrowExceptionForHR(Import(context, parmsId, capacity, pool, out cipher));
        }

        internal static void Ciphertext_Reserve(IntPtr thisptr, IntPtr context, ulong[] parmsId, ulong sizeCapacity)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Reserve1")]
            static extern int Import(IntPtr thisptr, IntPtr context, ulong[] parmsId, ulong sizeCapacity);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, parmsId, sizeCapacity));
        }

        internal static void Ciphertext_Reserve(IntPtr thisptr, IntPtr context, ulong sizeCapacity)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Reserve2")]
            static extern int Import(IntPtr thisptr, IntPtr context, ulong sizeCapacity);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, sizeCapacity));
        }

        internal static void Ciphertext_Reserve(IntPtr thisptr, ulong sizeCapacity)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Reserve3")]
            static extern int Import(IntPtr thisptr, ulong sizeCapacity);
            Marshal.ThrowExceptionForHR(Import(thisptr, sizeCapacity));
        }

        internal static void Ciphertext_Set(IntPtr thisptr, IntPtr assign)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Set))]
            static extern int Import(IntPtr thisptr, IntPtr assign);
            Marshal.ThrowExceptionForHR(Import(thisptr, assign));
        }

        internal static void Ciphertext_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Ciphertext_Size(IntPtr thisptr, out ulong size)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Size))]
            static extern int Import(IntPtr thisptr, out ulong size);
            Marshal.ThrowExceptionForHR(Import(thisptr, out size));
        }

        internal static void Ciphertext_SizeCapacity(IntPtr thisptr, out ulong sizeCapacity)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SizeCapacity))]
            static extern int Import(IntPtr thisptr, out ulong sizeCapacity);
            Marshal.ThrowExceptionForHR(Import(thisptr, out sizeCapacity));
        }

        internal static void Ciphertext_PolyModulusDegree(IntPtr thisptr, out ulong polyModulusDegree)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_PolyModulusDegree))]
            static extern int Import(IntPtr thisptr, out ulong polyModulusDegree);
            Marshal.ThrowExceptionForHR(Import(thisptr, out polyModulusDegree));
        }

        internal static void Ciphertext_CoeffModulusSize(IntPtr thisptr, out ulong coeffModCount)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_CoeffModulusSize))]
            static extern int Import(IntPtr thisptr, out ulong coeffModCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out coeffModCount));
        }

        internal static void Ciphertext_ParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_ParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void Ciphertext_SetParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SetParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void Ciphertext_Resize(IntPtr thisptr, IntPtr context, ulong[] parms_id, ulong size)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Resize1")]
            static extern int Import(IntPtr thisptr, IntPtr context, ulong[] parms_id, ulong size);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, parms_id, size));
        }

        internal static void Ciphertext_Resize(IntPtr thisptr, IntPtr context, ulong size)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Resize2")]
            static extern int Import(IntPtr thisptr, IntPtr context, ulong size);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, size));
        }

        internal static void Ciphertext_Resize(IntPtr thisptr, ulong size)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Resize3")]
            static extern int Import(IntPtr thisptr, ulong size);
            Marshal.ThrowExceptionForHR(Import(thisptr, size));
        }

        internal static void Ciphertext_Resize(IntPtr thisptr, ulong size, ulong polyModulusDegree, ulong coeffModCount)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_Resize4")]
            static extern int Import(IntPtr thisptr, ulong size, ulong polyModulusDegree, ulong coeffModCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, size, polyModulusDegree, coeffModCount));
        }

        internal static void Ciphertext_GetDataAt(IntPtr thisptr, ulong index, out ulong data)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_GetDataAt1")]
            static extern int Import(IntPtr thisptr, ulong index, out ulong data);
            Marshal.ThrowExceptionForHR(Import(thisptr, index, out data));
        }

        internal static void Ciphertext_GetDataAt(IntPtr thisptr, ulong polyIndex, ulong coeffIndex, out ulong data)
        {
            [DllImport(sealc, EntryPoint = "Ciphertext_GetDataAt2")]
            static extern int Import(IntPtr thisptr, ulong polyIndex, ulong coeffIndex, out ulong data);
            Marshal.ThrowExceptionForHR(Import(thisptr, polyIndex, coeffIndex, out data));
        }

        internal static void Ciphertext_SetDataAt(IntPtr thisptr, ulong index, ulong value)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SetDataAt))]
            static extern int Import(IntPtr thisptr, ulong index, ulong value);
            Marshal.ThrowExceptionForHR(Import(thisptr, index, value));
        }

        internal static void Ciphertext_IsNTTForm(IntPtr thisptr, out bool isNTTForm)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_IsNTTForm))]
            static extern int Import(IntPtr thisptr, out bool isNTTForm);
            Marshal.ThrowExceptionForHR(Import(thisptr, out isNTTForm));
        }

        internal static void Ciphertext_SetIsNTTForm(IntPtr thisptr, bool isNTTForm)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SetIsNTTForm))]
            static extern int Import(IntPtr thisptr, bool isNTTForm);
            Marshal.ThrowExceptionForHR(Import(thisptr, isNTTForm));
        }

        internal static void Ciphertext_Scale(IntPtr thisptr, out double scale)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Scale))]
            static extern int Import(IntPtr thisptr, out double scale);
            Marshal.ThrowExceptionForHR(Import(thisptr, out scale));
        }

        internal static void Ciphertext_SetScale(IntPtr thisptr, double scale)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SetScale))]
            static extern int Import(IntPtr thisptr, double scale);
            Marshal.ThrowExceptionForHR(Import(thisptr, scale));
        }

        internal static void Ciphertext_CorrectionFactor(IntPtr thisptr, out ulong correctionFactor)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_CorrectionFactor))]
            static extern int Import(IntPtr thisptr, out ulong correctionFactor);
            Marshal.ThrowExceptionForHR(Import(thisptr, out correctionFactor));
        }

        internal static void Ciphertext_SetCorrectionFactor(IntPtr thisptr, ulong correctionFactor)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SetCorrectionFactor))]
            static extern int Import(IntPtr thisptr, ulong correctionFactor);
            Marshal.ThrowExceptionForHR(Import(thisptr, correctionFactor));
        }

        internal static void Ciphertext_Release(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Release))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Ciphertext_IsTransparent(IntPtr thisptr, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_IsTransparent))]
            static extern int Import(IntPtr thisptr, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, out result));
        }

        internal static void Ciphertext_Pool(IntPtr thisptr, out IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Pool))]
            static extern int Import(IntPtr thisptr, out IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, out pool));
        }

        internal static void Ciphertext_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void Ciphertext_Save(
            IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void Ciphertext_Load(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_Load))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

        internal static void Ciphertext_UnsafeLoad(
            IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Ciphertext_UnsafeLoad))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

#endregion

#region Plaintext methods

        internal static void Plaintext_Create1(IntPtr memoryPoolHandle, out IntPtr plainText)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Create1))]
            static extern int Import(IntPtr memoryPoolHandle, out IntPtr plainText);
            Marshal.ThrowExceptionForHR(Import(memoryPoolHandle, out plainText));
        }

        internal static void Plaintext_Create2(ulong coeffCount, IntPtr memoryPoolHandle, out IntPtr plainText)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Create2))]
            static extern int Import(ulong coeffCount, IntPtr memoryPoolHandle, out IntPtr plainText);
            Marshal.ThrowExceptionForHR(Import(coeffCount, memoryPoolHandle, out plainText));
        }

        internal static void Plaintext_Create3(
            ulong capacity, ulong coeffCount, IntPtr memoryPoolHandle, out IntPtr plainText)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Create3))]
            static extern int Import(ulong capacity, ulong coeffCount, IntPtr memoryPoolHandle, out IntPtr plainText);
            Marshal.ThrowExceptionForHR(Import(capacity, coeffCount, memoryPoolHandle, out plainText));
        }

        internal static void Plaintext_Create4(string hexPoly, IntPtr memoryPoolHandle, out IntPtr plainText)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Create4), CharSet = CharSet.Ansi)]
            static extern int Import(string hexPoly, IntPtr memoryPoolHandle, out IntPtr plainText);
            Marshal.ThrowExceptionForHR(Import(hexPoly, memoryPoolHandle, out plainText));
        }

        internal static void Plaintext_Create5(IntPtr copy, out IntPtr plainText)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Create5))]
            static extern int Import(IntPtr copy, out IntPtr plainText);
            Marshal.ThrowExceptionForHR(Import(copy, out plainText));
        }

        internal static void Plaintext_Set(IntPtr thisptr, IntPtr assign)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_Set1")]
            static extern int Import(IntPtr thisptr, IntPtr assign);
            Marshal.ThrowExceptionForHR(Import(thisptr, assign));
        }

        internal static void Plaintext_Set(IntPtr thisptr, string hexPoly)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_Set2", CharSet = CharSet.Ansi)]
            static extern int Import(IntPtr thisptr, string hexPoly);
            Marshal.ThrowExceptionForHR(Import(thisptr, hexPoly));
        }

        internal static void Plaintext_Set(IntPtr thisptr, ulong constCoeff)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_Set3")]
            static extern int Import(IntPtr thisptr, ulong constCoeff);
            Marshal.ThrowExceptionForHR(Import(thisptr, constCoeff));
        }

        internal static void Plaintext_Set(IntPtr thisptr, ulong capacity, ulong[] coeffs)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_Set4")]
            static extern int Import(IntPtr thisptr, ulong capacity, ulong[] coeffs);
            Marshal.ThrowExceptionForHR(Import(thisptr, capacity, coeffs));
        }

        internal static void Plaintext_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Plaintext_CoeffCount(IntPtr thisptr, out ulong coeffCount)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_CoeffCount))]
            static extern int Import(IntPtr thisptr, out ulong coeffCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out coeffCount));
        }

        internal static void Plaintext_CoeffAt(IntPtr thisptr, ulong index, out ulong coeff)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_CoeffAt))]
            static extern int Import(IntPtr thisptr, ulong index, out ulong coeff);
            Marshal.ThrowExceptionForHR(Import(thisptr, index, out coeff));
        }

        internal static void Plaintext_SetCoeffAt(IntPtr thisptr, ulong index, ulong value)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_SetCoeffAt))]
            static extern int Import(IntPtr thisptr, ulong index, ulong value);
            Marshal.ThrowExceptionForHR(Import(thisptr, index, value));
        }

        internal static void Plaintext_ToString(IntPtr thisptr, StringBuilder outstr, ref ulong length)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_ToString), CharSet = CharSet.Ansi)]
            static extern int Import(IntPtr thisptr, StringBuilder outstr, ref ulong length);
            Marshal.ThrowExceptionForHR(Import(thisptr, outstr, ref length));
        }

        internal static void Plaintext_IsNTTForm(IntPtr thisptr, out bool isNTTForm)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_IsNTTForm))]
            static extern int Import(IntPtr thisptr, out bool isNTTForm);
            Marshal.ThrowExceptionForHR(Import(thisptr, out isNTTForm));
        }

        internal static void Plaintext_IsZero(IntPtr thisptr, out bool isZero)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_IsZero))]
            static extern int Import(IntPtr thisptr, out bool isZero);
            Marshal.ThrowExceptionForHR(Import(thisptr, out isZero));
        }

        internal static void Plaintext_SetZero(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_SetZero1")]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Plaintext_SetZero(IntPtr thisptr, ulong startCoeff)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_SetZero2")]
            static extern int Import(IntPtr thisptr, ulong startCoeff);
            Marshal.ThrowExceptionForHR(Import(thisptr, startCoeff));
        }

        internal static void Plaintext_SetZero(IntPtr thisptr, ulong startCoeff, ulong length)
        {
            [DllImport(sealc, EntryPoint = "Plaintext_SetZero3")]
            static extern int Import(IntPtr thisptr, ulong startCoeff, ulong length);
            Marshal.ThrowExceptionForHR(Import(thisptr, startCoeff, length));
        }

        internal static void Plaintext_GetParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_GetParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void Plaintext_SetParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_SetParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void Plaintext_Reserve(IntPtr thisptr, ulong capacity)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Reserve))]
            static extern int Import(IntPtr thisptr, ulong capacity);
            Marshal.ThrowExceptionForHR(Import(thisptr, capacity));
        }

        internal static void Plaintext_Resize(IntPtr thisptr, ulong coeffCount)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Resize))]
            static extern int Import(IntPtr thisptr, ulong coeffCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, coeffCount));
        }

        internal static void Plaintext_ShrinkToFit(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_ShrinkToFit))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Plaintext_Release(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Release))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Plaintext_Capacity(IntPtr thisptr, out ulong capacity)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Capacity))]
            static extern int Import(IntPtr thisptr, out ulong capacity);
            Marshal.ThrowExceptionForHR(Import(thisptr, out capacity));
        }

        internal static void Plaintext_SignificantCoeffCount(IntPtr thisptr, out ulong significantCoeffCount)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_SignificantCoeffCount))]
            static extern int Import(IntPtr thisptr, out ulong significantCoeffCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out significantCoeffCount));
        }

        internal static void Plaintext_NonZeroCoeffCount(IntPtr thisptr, out ulong nonZeroCoeffCount)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_NonZeroCoeffCount))]
            static extern int Import(IntPtr thisptr, out ulong nonZeroCoeffCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out nonZeroCoeffCount));
        }

        internal static void Plaintext_Scale(IntPtr thisptr, out double scale)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Scale))]
            static extern int Import(IntPtr thisptr, out double scale);
            Marshal.ThrowExceptionForHR(Import(thisptr, out scale));
        }

        internal static void Plaintext_SetScale(IntPtr thisptr, double scale)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_SetScale))]
            static extern int Import(IntPtr thisptr, double scale);
            Marshal.ThrowExceptionForHR(Import(thisptr, scale));
        }

        internal static void Plaintext_Equals(IntPtr thisptr, IntPtr otherptr, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Equals))]
            static extern int Import(IntPtr thisptr, IntPtr otherptr, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, otherptr, out result));
        }

        internal static void Plaintext_SwapData(IntPtr thisptr, ulong count, ulong[] newData)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_SwapData))]
            static extern int Import(IntPtr thisptr, ulong count, ulong[] newData);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, newData));
        }

        internal static void Plaintext_Pool(IntPtr thisptr, out IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Pool))]
            static extern int Import(IntPtr thisptr, out IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, out pool));
        }

        internal static void Plaintext_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void Plaintext_Save(
            IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void Plaintext_Load(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_Load))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

        internal static void Plaintext_UnsafeLoad(
            IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(Plaintext_UnsafeLoad))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

#endregion

#region KSwitchKeys methods

        internal static void KSwitchKeys_Create(out IntPtr kswitchKeys)
        {
            [DllImport(sealc, EntryPoint = "KSwitchKeys_Create1")]
            static extern int Import(out IntPtr kswitchKeys);
            Marshal.ThrowExceptionForHR(Import(out kswitchKeys));
        }

        internal static void KSwitchKeys_Create(IntPtr copy, out IntPtr kswitchKeys)
        {
            [DllImport(sealc, EntryPoint = "KSwitchKeys_Create2")]
            static extern int Import(IntPtr copy, out IntPtr kswitchKeys);
            Marshal.ThrowExceptionForHR(Import(copy, out kswitchKeys));
        }

        internal static void KSwitchKeys_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void KSwitchKeys_Set(IntPtr thisptr, IntPtr assignptr)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_Set))]
            static extern int Import(IntPtr thisptr, IntPtr assignptr);
            Marshal.ThrowExceptionForHR(Import(thisptr, assignptr));
        }

        internal static void KSwitchKeys_Size(IntPtr thisptr, out ulong size)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_Size))]
            static extern int Import(IntPtr thisptr, out ulong size);
            Marshal.ThrowExceptionForHR(Import(thisptr, out size));
        }

        internal static void KSwitchKeys_ClearDataAndReserve(IntPtr thisptr, ulong size)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_ClearDataAndReserve))]
            static extern int Import(IntPtr thisptr, ulong size);
            Marshal.ThrowExceptionForHR(Import(thisptr, size));
        }

        internal static void KSwitchKeys_RawSize(IntPtr thisptr, out ulong keyCount)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_RawSize))]
            static extern int Import(IntPtr thisptr, out ulong keyCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out keyCount));
        }

        internal static void KSwitchKeys_GetKeyList(IntPtr thisptr, ulong index, ref ulong count, IntPtr[] key_list)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_GetKeyList))]
            static extern int Import(IntPtr thisptr, ulong index, ref ulong count, IntPtr[] key_list);
            Marshal.ThrowExceptionForHR(Import(thisptr, index, ref count, key_list));
        }

        internal static void KSwitchKeys_AddKeyList(IntPtr thisptr, ulong count, IntPtr[] key_list)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_AddKeyList))]
            static extern int Import(IntPtr thisptr, ulong count, IntPtr[] key_list);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, key_list));
        }

        internal static void KSwitchKeys_GetParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_GetParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void KSwitchKeys_SetParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_SetParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void KSwitchKeys_Pool(IntPtr thisptr, out IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_Pool))]
            static extern int Import(IntPtr thisptr, out IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, out pool));
        }

        internal static void KSwitchKeys_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void KSwitchKeys_Save(
            IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void KSwitchKeys_Load(
            IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_Load))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

        internal static void KSwitchKeys_UnsafeLoad(
            IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(KSwitchKeys_UnsafeLoad))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

#endregion

#region GaloisKeys methods

        internal static void GaloisKeys_GetIndex(uint galoisElt, out ulong index)
        {
            [DllImport(sealc, EntryPoint = nameof(GaloisKeys_GetIndex))]
            static extern int Import(uint galoisElt, out ulong index);
            Marshal.ThrowExceptionForHR(Import(galoisElt, out index));
        }

#endregion

#region KeyGenerator methods

        internal static void KeyGenerator_Create(IntPtr sealContext, out IntPtr keyGenerator)
        {
            [DllImport(sealc, EntryPoint = "KeyGenerator_Create1")]
            static extern int Import(IntPtr sealContext, out IntPtr keyGenerator);
            Marshal.ThrowExceptionForHR(Import(sealContext, out keyGenerator));
        }

        internal static void KeyGenerator_Create(IntPtr sealContext, IntPtr secretKey, out IntPtr keyGenerator)
        {
            [DllImport(sealc, EntryPoint = "KeyGenerator_Create2")]
            static extern int Import(IntPtr sealContext, IntPtr secretKey, out IntPtr keyGenerator);
            Marshal.ThrowExceptionForHR(Import(sealContext, secretKey, out keyGenerator));
        }

        internal static void KeyGenerator_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void KeyGenerator_CreateRelinKeys(IntPtr thisptr, bool save_seed, out IntPtr relin_keys)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_CreateRelinKeys))]
            static extern int Import(IntPtr thisptr, bool save_seed, out IntPtr relin_keys);
            Marshal.ThrowExceptionForHR(Import(thisptr, save_seed, out relin_keys));
        }

        internal static void KeyGenerator_CreateGaloisKeysAll(IntPtr thisptr, bool save_seed, out IntPtr galoisKeys)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_CreateGaloisKeysAll))]
            static extern int Import(IntPtr thisptr, bool save_seed, out IntPtr galoisKeys);
            Marshal.ThrowExceptionForHR(Import(thisptr, save_seed, out galoisKeys));
        }

        internal static void KeyGenerator_CreateGaloisKeysFromElts(
            IntPtr thisptr, ulong count, uint[] galoisElts, bool save_seed, out IntPtr galoisKeys)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_CreateGaloisKeysFromElts))]
            static extern int Import(
                IntPtr thisptr, ulong count, uint[] galoisElts, bool save_seed, out IntPtr galoisKeys);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, galoisElts, save_seed, out galoisKeys));
        }

        internal static void KeyGenerator_CreateGaloisKeysFromSteps(
            IntPtr thisptr, ulong count, int[] steps, bool save_seed, out IntPtr galoisKeys)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_CreateGaloisKeysFromSteps))]
            static extern int Import(IntPtr thisptr, ulong count, int[] steps, bool save_seed, out IntPtr galoisKeys);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, steps, save_seed, out galoisKeys));
        }

        internal static void KeyGenerator_CreatePublicKey(IntPtr thisptr, bool save_seed, out IntPtr publicKey)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_CreatePublicKey))]
            static extern int Import(IntPtr thisptr, bool save_seed, out IntPtr publicKey);
            Marshal.ThrowExceptionForHR(Import(thisptr, save_seed, out publicKey));
        }

        internal static void KeyGenerator_SecretKey(IntPtr thisptr, out IntPtr secretKey)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_SecretKey))]
            static extern int Import(IntPtr thisptr, out IntPtr secretKey);
            Marshal.ThrowExceptionForHR(Import(thisptr, out secretKey));
        }

        internal static void KeyGenerator_ContextUsingKeyswitching(IntPtr thisptr, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(KeyGenerator_ContextUsingKeyswitching))]
            static extern int Import(IntPtr thisptr, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, out result));
        }

#endregion

#region RelinKeys methods

        internal static void RelinKeys_GetIndex(ulong keyPower, out ulong index)
        {
            [DllImport(sealc, EntryPoint = nameof(RelinKeys_GetIndex))]
            static extern int Import(ulong keyPower, out ulong index);
            Marshal.ThrowExceptionForHR(Import(keyPower, out index));
        }

#endregion

#region PublicKey methods

        internal static void PublicKey_Create(out IntPtr publicKey)
        {
            [DllImport(sealc, EntryPoint = "PublicKey_Create1")]
            static extern int Import(out IntPtr publicKey);
            Marshal.ThrowExceptionForHR(Import(out publicKey));
        }

        internal static void PublicKey_Create(IntPtr copy, out IntPtr publicKey)
        {
            [DllImport(sealc, EntryPoint = "PublicKey_Create2")]
            static extern int Import(IntPtr copy, out IntPtr publicKey);
            Marshal.ThrowExceptionForHR(Import(copy, out publicKey));
        }

        internal static void PublicKey_Set(IntPtr thisptr, IntPtr assign)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_Set))]
            static extern int Import(IntPtr thisptr, IntPtr assign);
            Marshal.ThrowExceptionForHR(Import(thisptr, assign));
        }

        internal static void PublicKey_Data(IntPtr thisptr, out IntPtr data)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_Data))]
            static extern int Import(IntPtr thisptr, out IntPtr data);
            Marshal.ThrowExceptionForHR(Import(thisptr, out data));
        }

        internal static void PublicKey_ParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_ParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void PublicKey_Pool(IntPtr thisptr, out IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_Pool))]
            static extern int Import(IntPtr thisptr, out IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, out pool));
        }

        internal static void PublicKey_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void PublicKey_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void PublicKey_Save(
            IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void PublicKey_Load(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_Load))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

        internal static void PublicKey_UnsafeLoad(
            IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(PublicKey_UnsafeLoad))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

#endregion

#region SecretKey methods

        internal static void SecretKey_Create(out IntPtr secretKey)
        {
            [DllImport(sealc, EntryPoint = "SecretKey_Create1")]
            static extern int Import(out IntPtr secretKey);
            Marshal.ThrowExceptionForHR(Import(out secretKey));
        }

        internal static void SecretKey_Create(IntPtr copy, out IntPtr secretKey)
        {
            [DllImport(sealc, EntryPoint = "SecretKey_Create2")]
            static extern int Import(IntPtr copy, out IntPtr secretKey);
            Marshal.ThrowExceptionForHR(Import(copy, out secretKey));
        }

        internal static void SecretKey_Set(IntPtr thisptr, IntPtr assign)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_Set))]
            static extern int Import(IntPtr thisptr, IntPtr assign);
            Marshal.ThrowExceptionForHR(Import(thisptr, assign));
        }

        internal static void SecretKey_Data(IntPtr thisptr, out IntPtr data)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_Data))]
            static extern int Import(IntPtr thisptr, out IntPtr data);
            Marshal.ThrowExceptionForHR(Import(thisptr, out data));
        }

        internal static void SecretKey_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void SecretKey_ParmsId(IntPtr thisptr, ulong[] parmsId)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_ParmsId))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId));
        }

        internal static void SecretKey_Pool(IntPtr thisptr, out IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_Pool))]
            static extern int Import(IntPtr thisptr, out IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, out pool));
        }

        internal static void SecretKey_SaveSize(IntPtr thisptr, byte comprMode, out long result)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_SaveSize))]
            static extern int Import(IntPtr thisptr, byte comprMode, out long result);
            Marshal.ThrowExceptionForHR(Import(thisptr, comprMode, out result));
        }

        internal static void SecretKey_Save(
            IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_Save))]
            static extern int Import(IntPtr thisptr, byte[] outptr, ulong size, byte comprMode, out long outBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, outptr, size, comprMode, out outBytes));
        }

        internal static void SecretKey_Load(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_Load))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

        internal static void SecretKey_UnsafeLoad(
            IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes)
        {
            [DllImport(sealc, EntryPoint = nameof(SecretKey_UnsafeLoad))]
            static extern int Import(IntPtr thisptr, IntPtr context, byte[] inptr, ulong size, out long inBytes);
            Marshal.ThrowExceptionForHR(Import(thisptr, context, inptr, size, out inBytes));
        }

#endregion

#region MemoryManager methods

        internal static void MemoryManager_GetPool(int profOpt, bool clearOnDestruction, out IntPtr handle)
        {
            [DllImport(sealc, EntryPoint = "MemoryManager_GetPool1")]
            static extern int Import(int profOpt, bool clearOnDestruction, out IntPtr handle);
            Marshal.ThrowExceptionForHR(Import(profOpt, clearOnDestruction, out handle));
        }

        internal static void MemoryManager_GetPool(out IntPtr handle)
        {
            [DllImport(sealc, EntryPoint = "MemoryManager_GetPool2")]
            static extern int Import(out IntPtr handle);
            Marshal.ThrowExceptionForHR(Import(out handle));
        }

        internal static void MemoryManager_SwitchProfile(IntPtr newProfile)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryManager_SwitchProfile))]
            static extern int Import(IntPtr newProfile);
            Marshal.ThrowExceptionForHR(Import(newProfile));
        }

#endregion

#region MMProf methods

        internal static void MMProf_CreateGlobal(out IntPtr profile)
        {
            [DllImport(sealc, EntryPoint = nameof(MMProf_CreateGlobal))]
            static extern int Import(out IntPtr profile);
            Marshal.ThrowExceptionForHR(Import(out profile));
        }

        internal static void MMProf_CreateFixed(IntPtr pool, out IntPtr profile)
        {
            [DllImport(sealc, EntryPoint = nameof(MMProf_CreateFixed))]
            static extern int Import(IntPtr pool, out IntPtr profile);
            Marshal.ThrowExceptionForHR(Import(pool, out profile));
        }

        internal static void MMProf_CreateNew(out IntPtr profile)
        {
            [DllImport(sealc, EntryPoint = nameof(MMProf_CreateNew))]
            static extern int Import(out IntPtr profile);
            Marshal.ThrowExceptionForHR(Import(out profile));
        }

        internal static void MMProf_CreateThreadLocal(out IntPtr profile)
        {
            [DllImport(sealc, EntryPoint = nameof(MMProf_CreateThreadLocal))]
            static extern int Import(out IntPtr profile);
            Marshal.ThrowExceptionForHR(Import(out profile));
        }

        internal static void MMProf_GetPool(IntPtr thisptr, out IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = nameof(MMProf_GetPool))]
            static extern int Import(IntPtr thisptr, out IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, out pool));
        }

        internal static void MMProf_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(MMProf_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

#endregion

#region MemoryPoolHandle methods

        internal static void MemoryPoolHandle_Create(out IntPtr handlePtr)
        {
            [DllImport(sealc, EntryPoint = "MemoryPoolHandle_Create1")]
            static extern int Import(out IntPtr handlePtr);
            Marshal.ThrowExceptionForHR(Import(out handlePtr));
        }

        internal static void MemoryPoolHandle_Create(IntPtr other, out IntPtr handlePtr)
        {
            [DllImport(sealc, EntryPoint = "MemoryPoolHandle_Create2")]
            static extern int Import(IntPtr other, out IntPtr handlePtr);
            Marshal.ThrowExceptionForHR(Import(other, out handlePtr));
        }

        internal static void MemoryPoolHandle_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void MemoryPoolHandle_Set(IntPtr thisptr, IntPtr assignptr)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_Set))]
            static extern int Import(IntPtr thisptr, IntPtr assignptr);
            Marshal.ThrowExceptionForHR(Import(thisptr, assignptr));
        }

        internal static void MemoryPoolHandle_Global(out IntPtr handlePtr)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_Global))]
            static extern int Import(out IntPtr handlePtr);
            Marshal.ThrowExceptionForHR(Import(out handlePtr));
        }

        internal static void MemoryPoolHandle_ThreadLocal(out IntPtr handlePtr)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_ThreadLocal))]
            static extern int Import(out IntPtr handlePtr);
            Marshal.ThrowExceptionForHR(Import(out handlePtr));
        }

        internal static void MemoryPoolHandle_New(bool clearOnDestruction, out IntPtr handlePtr)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_New))]
            static extern int Import(bool clearOnDestruction, out IntPtr handlePtr);
            Marshal.ThrowExceptionForHR(Import(clearOnDestruction, out handlePtr));
        }

        internal static void MemoryPoolHandle_PoolCount(IntPtr thisptr, out ulong count)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_PoolCount))]
            static extern int Import(IntPtr thisptr, out ulong count);
            Marshal.ThrowExceptionForHR(Import(thisptr, out count));
        }

        internal static void MemoryPoolHandle_AllocByteCount(IntPtr thisptr, out ulong count)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_AllocByteCount))]
            static extern int Import(IntPtr thisptr, out ulong count);
            Marshal.ThrowExceptionForHR(Import(thisptr, out count));
        }

        internal static void MemoryPoolHandle_UseCount(IntPtr thisptr, out long count)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_UseCount))]
            static extern int Import(IntPtr thisptr, out long count);
            Marshal.ThrowExceptionForHR(Import(thisptr, out count));
        }

        internal static void MemoryPoolHandle_IsInitialized(IntPtr thisptr, out bool initialized)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_IsInitialized))]
            static extern int Import(IntPtr thisptr, out bool initialized);
            Marshal.ThrowExceptionForHR(Import(thisptr, out initialized));
        }

        internal static void MemoryPoolHandle_Equals(IntPtr thisptr, IntPtr otherptr, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(MemoryPoolHandle_Equals))]
            static extern int Import(IntPtr thisptr, IntPtr otherptr, out bool result);
            Marshal.ThrowExceptionForHR(Import(thisptr, otherptr, out result));
        }

#endregion

#region Encryptor methods

        internal static void Encryptor_Create(IntPtr context, IntPtr publicKey, IntPtr secretKey, out IntPtr encryptor)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_Create))]
            static extern int Import(IntPtr context, IntPtr publicKey, IntPtr secretKey, out IntPtr encryptor);
            Marshal.ThrowExceptionForHR(Import(context, publicKey, secretKey, out encryptor));
        }

        internal static void Encryptor_SetPublicKey(IntPtr thisptr, IntPtr publicKey)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_SetPublicKey))]
            static extern int Import(IntPtr thisptr, IntPtr publicKey);
            Marshal.ThrowExceptionForHR(Import(thisptr, publicKey));
        }

        internal static void Encryptor_SetSecretKey(IntPtr thisptr, IntPtr secretKey)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_SetSecretKey))]
            static extern int Import(IntPtr thisptr, IntPtr secretKey);
            Marshal.ThrowExceptionForHR(Import(thisptr, secretKey));
        }

        internal static void Encryptor_Encrypt(IntPtr thisptr, IntPtr plaintext, IntPtr destination, IntPtr poolHandle)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_Encrypt))]
            static extern int Import(IntPtr thisptr, IntPtr plaintext, IntPtr destination, IntPtr poolHandle);
            Marshal.ThrowExceptionForHR(Import(thisptr, plaintext, destination, poolHandle));
        }

        internal static void Encryptor_EncryptZero1(
            IntPtr thisptr, ulong[] parmsId, IntPtr destination, IntPtr poolHandle)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_EncryptZero1))]
            static extern int Import(IntPtr thisptr, ulong[] parmsId, IntPtr destination, IntPtr poolHandle);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId, destination, poolHandle));
        }

        internal static void Encryptor_EncryptZero2(IntPtr thisptr, IntPtr destination, IntPtr poolHandle)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_EncryptZero2))]
            static extern int Import(IntPtr thisptr, IntPtr destination, IntPtr poolHandle);
            Marshal.ThrowExceptionForHR(Import(thisptr, destination, poolHandle));
        }

        internal static void Encryptor_EncryptSymmetric(
            IntPtr thisptr, IntPtr plaintext, bool save_seed, IntPtr destination, IntPtr poolHandle)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_EncryptSymmetric))]
            static extern int Import(
                IntPtr thisptr, IntPtr plaintext, bool save_seed, IntPtr destination, IntPtr poolHandle);
            Marshal.ThrowExceptionForHR(Import(thisptr, plaintext, save_seed, destination, poolHandle));
        }

        internal static void Encryptor_EncryptZeroSymmetric1(
            IntPtr thisptr, ulong[] parmsId, bool save_seed, IntPtr destination, IntPtr poolHandle)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_EncryptZeroSymmetric1))]
            static extern int Import(
                IntPtr thisptr, ulong[] parmsId, bool save_seed, IntPtr destination, IntPtr poolHandle);
            Marshal.ThrowExceptionForHR(Import(thisptr, parmsId, save_seed, destination, poolHandle));
        }

        internal static void Encryptor_EncryptZeroSymmetric2(
            IntPtr thisptr, bool save_seed, IntPtr destination, IntPtr poolHandle)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_EncryptZeroSymmetric2))]
            static extern int Import(IntPtr thisptr, bool save_seed, IntPtr destination, IntPtr poolHandle);
            Marshal.ThrowExceptionForHR(Import(thisptr, save_seed, destination, poolHandle));
        }

        internal static void Encryptor_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Encryptor_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

#endregion

#region Decryptor methods

        internal static void Decryptor_Create(IntPtr context, IntPtr secretKey, out IntPtr decryptor)
        {
            [DllImport(sealc, EntryPoint = nameof(Decryptor_Create))]
            static extern int Import(IntPtr context, IntPtr secretKey, out IntPtr decryptor);
            Marshal.ThrowExceptionForHR(Import(context, secretKey, out decryptor));
        }

        internal static void Decryptor_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(Decryptor_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void Decryptor_Decrypt(IntPtr thisptr, IntPtr encrypted, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = nameof(Decryptor_Decrypt))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, destination));
        }

        internal static void Decryptor_InvariantNoiseBudget(
            IntPtr thisptr, IntPtr encrypted, out int invariantNoiseBudget)
        {
            [DllImport(sealc, EntryPoint = nameof(Decryptor_InvariantNoiseBudget))]
            static extern int Import(IntPtr thisptr, IntPtr encrypted, out int invariantNoiseBudget);
            Marshal.ThrowExceptionForHR(Import(thisptr, encrypted, out invariantNoiseBudget));
        }

#endregion

#region CKKSEncoder methods

        internal static void CKKSEncoder_Create(IntPtr context, out IntPtr ckksEncoder)
        {
            [DllImport(sealc, EntryPoint = nameof(CKKSEncoder_Create))]
            static extern int Import(IntPtr context, out IntPtr ckksEncoder);
            Marshal.ThrowExceptionForHR(Import(context, out ckksEncoder));
        }

        internal static void CKKSEncoder_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(CKKSEncoder_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void CKKSEncoder_EncodeDouble(
            IntPtr thisptr, ulong valueCount, double[] values, ulong[] parms_id, double scale, IntPtr destination,
            IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Encode1")]
            static extern int Import(
                IntPtr thisptr, ulong valueCount, double[] values, ulong[] parms_id, double scale, IntPtr destination,
                IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, valueCount, values, parms_id, scale, destination, pool));
        }

        internal static void CKKSEncoder_EncodeComplex(
            IntPtr thisptr, ulong valueCount, double[] values, ulong[] parms_id, double scale, IntPtr destination,
            IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Encode2")]
            static extern int Import(
                IntPtr thisptr, ulong valueCount, double[] values, ulong[] parms_id, double scale, IntPtr destination,
                IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, valueCount, values, parms_id, scale, destination, pool));
        }

        internal static void CKKSEncoder_Encode(
            IntPtr thisptr, double value, ulong[] parms_id, double scale, IntPtr destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Encode3")]
            static extern int Import(
                IntPtr thisptr, double value, ulong[] parms_id, double scale, IntPtr destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, value, parms_id, scale, destination, pool));
        }

        internal static void CKKSEncoder_Encode(
            IntPtr thisptr, double valueRe, double valueIm, ulong[] parms_id, double scale, IntPtr destination,
            IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Encode4")]
            static extern int Import(
                IntPtr thisptr, double valueRe, double valueIm, ulong[] parms_id, double scale, IntPtr destination,
                IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, valueRe, valueIm, parms_id, scale, destination, pool));
        }

        internal static void CKKSEncoder_Encode(IntPtr thisptr, long value, ulong[] parms_id, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Encode5")]
            static extern int Import(IntPtr thisptr, long value, ulong[] parms_id, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, value, parms_id, destination));
        }

        internal static void CKKSEncoder_DecodeDouble(
            IntPtr thisptr, IntPtr plain, ref ulong valueCount, double[] values, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Decode1")]
            static extern int Import(IntPtr thisptr, IntPtr plain, ref ulong valueCount, double[] values, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, ref valueCount, values, pool));
        }

        internal static void CKKSEncoder_DecodeComplex(
            IntPtr thisptr, IntPtr plain, ref ulong valueCount, double[] values, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "CKKSEncoder_Decode2")]
            static extern int Import(IntPtr thisptr, IntPtr plain, ref ulong valueCount, double[] values, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, ref valueCount, values, pool));
        }

        internal static void CKKSEncoder_SlotCount(IntPtr thisptr, out ulong slotCount)
        {
            [DllImport(sealc, EntryPoint = nameof(CKKSEncoder_SlotCount))]
            static extern int Import(IntPtr thisptr, out ulong slotCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out slotCount));
        }

#endregion

#region BatchEncoder methods

        internal static void BatchEncoder_Create(IntPtr context, out IntPtr batchEncoder)
        {
            [DllImport(sealc, EntryPoint = nameof(BatchEncoder_Create))]
            static extern int Import(IntPtr context, out IntPtr batchEncoder);
            Marshal.ThrowExceptionForHR(Import(context, out batchEncoder));
        }

        internal static void BatchEncoder_Destroy(IntPtr thisptr)
        {
            [DllImport(sealc, EntryPoint = nameof(BatchEncoder_Destroy))]
            static extern int Import(IntPtr thisptr);
            Marshal.ThrowExceptionForHR(Import(thisptr));
        }

        internal static void BatchEncoder_Encode(IntPtr thisptr, ulong count, ulong[] values, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = "BatchEncoder_Encode1")]
            static extern int Import(IntPtr thisptr, ulong count, ulong[] values, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, values, destination));
        }

        internal static void BatchEncoder_Encode(IntPtr thisptr, ulong count, long[] values, IntPtr destination)
        {
            [DllImport(sealc, EntryPoint = "BatchEncoder_Encode2")]
            static extern int Import(IntPtr thisptr, ulong count, long[] values, IntPtr destination);
            Marshal.ThrowExceptionForHR(Import(thisptr, count, values, destination));
        }

        internal static void BatchEncoder_Decode(
            IntPtr thisptr, IntPtr plain, ref ulong count, ulong[] destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "BatchEncoder_Decode1")]
            static extern int Import(IntPtr thisptr, IntPtr plain, ref ulong count, ulong[] destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, ref count, destination, pool));
        }

        internal static void BatchEncoder_Decode(
            IntPtr thisptr, IntPtr plain, ref ulong count, long[] destination, IntPtr pool)
        {
            [DllImport(sealc, EntryPoint = "BatchEncoder_Decode2")]
            static extern int Import(IntPtr thisptr, IntPtr plain, ref ulong count, long[] destination, IntPtr pool);
            Marshal.ThrowExceptionForHR(Import(thisptr, plain, ref count, destination, pool));
        }

        internal static void BatchEncoder_GetSlotCount(IntPtr thisptr, out ulong slotCount)
        {
            [DllImport(sealc, EntryPoint = nameof(BatchEncoder_GetSlotCount))]
            static extern int Import(IntPtr thisptr, out ulong slotCount);
            Marshal.ThrowExceptionForHR(Import(thisptr, out slotCount));
        }

#endregion

#region ValCheck methods

        internal static void ValCheck_Plaintext_IsValidFor(IntPtr plaintext, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_Plaintext_IsValidFor))]
            static extern int Import(IntPtr plaintext, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(plaintext, context, out result));
        }

        internal static void ValCheck_Ciphertext_IsValidFor(IntPtr ciphertext, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_Ciphertext_IsValidFor))]
            static extern int Import(IntPtr ciphertext, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(ciphertext, context, out result));
        }

        internal static void ValCheck_SecretKey_IsValidFor(IntPtr secretKey, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_SecretKey_IsValidFor))]
            static extern int Import(IntPtr secretKey, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(secretKey, context, out result));
        }

        internal static void ValCheck_PublicKey_IsValidFor(IntPtr publicKey, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_PublicKey_IsValidFor))]
            static extern int Import(IntPtr publicKey, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(publicKey, context, out result));
        }

        internal static void ValCheck_KSwitchKeys_IsValidFor(IntPtr kswitchKeys, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_KSwitchKeys_IsValidFor))]
            static extern int Import(IntPtr kswitchKeys, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(kswitchKeys, context, out result));
        }

        internal static void ValCheck_RelinKeys_IsValidFor(IntPtr relinKeys, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_RelinKeys_IsValidFor))]
            static extern int Import(IntPtr relinKeys, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(relinKeys, context, out result));
        }

        internal static void ValCheck_GaloisKeys_IsValidFor(IntPtr galoisKeys, IntPtr context, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(ValCheck_GaloisKeys_IsValidFor))]
            static extern int Import(IntPtr galoisKeys, IntPtr context, out bool result);
            Marshal.ThrowExceptionForHR(Import(galoisKeys, context, out result));
        }

#endregion

#region Serialization methods

        internal static void Serialization_SEALMagic(out ushort result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_SEALMagic))]
            static extern int Import(out ushort result);
            Marshal.ThrowExceptionForHR(Import(out result));
        }

        internal static void Serialization_SEALHeaderSize(out byte result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_SEALHeaderSize))]
            static extern int Import(out byte result);
            Marshal.ThrowExceptionForHR(Import(out result));
        }

        internal static void Serialization_FormatVersionMajor(out byte result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_FormatVersionMajor))]
            static extern int Import(out byte result);
            Marshal.ThrowExceptionForHR(Import(out result));
        }

        internal static void Serialization_FormatVersionMinor(out byte result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_FormatVersionMinor))]
            static extern int Import(out byte result);
            Marshal.ThrowExceptionForHR(Import(out result));
        }

        internal static void Serialization_IsSupportedComprMode(byte comprMode, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_IsSupportedComprMode))]
            static extern int Import(byte comprMode, out bool result);
            Marshal.ThrowExceptionForHR(Import(comprMode, out result));
        }

        internal static void Serialization_ComprModeDefault(out byte result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_ComprModeDefault))]
            static extern int Import(out byte result);
            Marshal.ThrowExceptionForHR(Import(out result));
        }

        internal static void Serialization_IsCompatibleVersion(byte[] headerptr, ulong size, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_IsCompatibleVersion))]
            static extern int Import(byte[] headerptr, ulong size, out bool result);
            Marshal.ThrowExceptionForHR(Import(headerptr, size, out result));
        }

        internal static void Serialization_IsValidHeader(byte[] headerptr, ulong size, out bool result)
        {
            [DllImport(sealc, EntryPoint = nameof(Serialization_IsValidHeader))]
            static extern int Import(byte[] headerptr, ulong size, out bool result);
            Marshal.ThrowExceptionForHR(Import(headerptr, size, out result));
        }

#endregion

        public static class Errors
        {
            public const uint NoError = 0;
            public const uint InsufficientBuffer = 122;
            public const uint BadArguments = 160;
            public const uint InvalidIndex = 1413;
            public const uint InvalidOperation = 4317;
            public const uint HRPointer = 0x80004003;
            public const uint HRInvalidIndex = 0x80070585;
            public const uint HRInvalidOperation = 0x800710DD;
        }
    }
}
