// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

using Microsoft.Research.SEAL;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Buffers.Binary;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;

namespace SEALNetTest
{
    [TestClass]
    public class NativeMethodsTests
    {
        [TestMethod]
        public void ImportsReturnErrorCodeTest()
        {
            IntPtr library = NativeLibrary.Load("sealc", typeof(SEALContext).Assembly, null);
            foreach (MethodInfo method in GetNativeMethods(imports: true))
            {
                DllImportAttribute import = method.GetCustomAttribute<DllImportAttribute>();
                Assert.IsTrue(NativeLibrary.TryGetExport(library, import.EntryPoint, out _), import.EntryPoint);
                Assert.IsTrue(import.PreserveSig, import.EntryPoint);
                Assert.AreEqual(typeof(int), method.ReturnType, import.EntryPoint);
            }
        }

        [TestMethod]
        public void ErrorCodesAreCheckedTest()
        {
            MethodInfo check = typeof(Marshal).GetMethod(nameof(Marshal.ThrowExceptionForHR), new[] { typeof(int) });
            foreach (MethodInfo method in GetNativeMethods(imports: false))
            {
                // The import and the check are called back to back, followed only by ret, and by nop in Debug mode
                byte[] code = method.GetMethodBody().GetILAsByteArray();
                int end = Array.FindLastIndex(code, b => b != OpCodes.Nop.Value && b != OpCodes.Ret.Value) + 1;
                MethodBase import = GetCalledMethod(method, code, end - 10);
                Assert.IsTrue(import.Attributes.HasFlag(MethodAttributes.PinvokeImpl), method.Name);
                Assert.AreEqual(check, GetCalledMethod(method, code, end - 5), method.Name);
            }
        }

        private static MethodBase GetCalledMethod(MethodInfo caller, byte[] code, int offset)
        {
            Assert.AreEqual(OpCodes.Call.Value, code[offset], caller.Name);
            return caller.Module.ResolveMethod(BinaryPrimitives.ReadInt32LittleEndian(code.AsSpan(offset + 1)));
        }

        private static MethodInfo[] GetNativeMethods(bool imports)
        {
            Type type = typeof(SEALContext).Assembly.GetType("Microsoft.Research.SEAL.NativeMethods", true);
            MethodInfo[] methods = type.GetMethods(BindingFlags.NonPublic | BindingFlags.Static)
                .Where(method => method.Attributes.HasFlag(MethodAttributes.PinvokeImpl) == imports).ToArray();
            Assert.AreNotEqual(0, methods.Length);
            return methods;
        }
    }
}
