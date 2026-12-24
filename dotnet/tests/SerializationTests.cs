// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

using Microsoft.VisualStudio.TestTools.UnitTesting;
using Microsoft.Research.SEAL;
using System;
using System.IO;
using System.Text;

namespace SEALNetTest
{
    [TestClass]
    public class SerializationTests
    {
        [TestMethod]
        public void IsValidHeader()
        {
            Assert.AreEqual(Serialization.SEALHeaderSize, 0x10);

            Serialization.SEALHeader header = new Serialization.SEALHeader();
            Assert.IsTrue(Serialization.IsValidHeader(header));

            Serialization.SEALHeader invalidHeader = new Serialization.SEALHeader();
            invalidHeader.Magic = 0x1212;
            Assert.IsFalse(Serialization.IsValidHeader(invalidHeader));
            invalidHeader.Magic = Serialization.SEALMagic;
            Assert.AreEqual(Serialization.SEALHeaderSize, invalidHeader.HeaderSize);
            invalidHeader.VersionMajor = 0x02;
            Assert.IsFalse(Serialization.IsValidHeader(invalidHeader));
            invalidHeader.VersionMajor = SEALVersion.Major;
            invalidHeader.ComprMode = ComprModeType.BitPack;
            for (byte minor = 0; minor < 6; minor++)
            {
                invalidHeader.VersionMinor = minor;
                Assert.IsFalse(Serialization.IsValidHeader(invalidHeader));
            }
            invalidHeader.VersionMinor = 6;
            Assert.IsTrue(Serialization.IsValidHeader(invalidHeader));
            invalidHeader.VersionMajor = 3;
            Assert.IsFalse(Serialization.IsValidHeader(invalidHeader));
            invalidHeader.VersionMajor = SEALVersion.Major;
            invalidHeader.ComprMode = (ComprModeType)0x04;
            Assert.IsFalse(Serialization.IsValidHeader(invalidHeader));
        }

        [TestMethod]
        public void PreviousMinorVersionCompatibility()
        {
            Serialization.SEALHeader header = new Serialization.SEALHeader();
            for (byte minor = 0; minor <= SEALVersion.Minor; minor++)
            {
                header.VersionMinor = minor;
                Assert.IsTrue(Serialization.IsCompatibleVersion(header));
            }

            header.VersionMinor = checked((byte)(SEALVersion.Minor + 1));
            Assert.IsFalse(Serialization.IsCompatibleVersion(header));
        }

        [TestMethod]
        public void SEALHeaderSaveLoad()
        {
            Serialization.SEALHeader header = new Serialization.SEALHeader();
            Serialization.SEALHeader loaded = new Serialization.SEALHeader();
            using (MemoryStream mem = new MemoryStream())
            {
                // Bit-packed data has serialization format version 4.6
                header.VersionMinor = 6;
                header.ComprMode = ComprModeType.BitPack;
                header.Size = 256;
                Assert.IsTrue(Serialization.IsValidHeader(header));

                Serialization.SaveHeader(header, mem);
                mem.Seek(offset: 0, loc: SeekOrigin.Begin);
                Serialization.LoadHeader(mem, loaded);

                Assert.AreEqual(loaded.Magic, header.Magic);
                Assert.AreEqual(loaded.HeaderSize, header.HeaderSize);
                Assert.AreEqual(loaded.VersionMajor, header.VersionMajor);
                Assert.AreEqual(loaded.VersionMinor, header.VersionMinor);
                Assert.AreEqual(loaded.ComprMode, header.ComprMode);
                Assert.AreEqual(loaded.Reserved, header.Reserved);
                Assert.AreEqual(loaded.Size, header.Size);
            }
        }

        [TestMethod]
        public void FormatVersion()
        {
            Assert.AreEqual((byte)4, Serialization.FormatVersionMajor);
            Assert.AreEqual((byte)0, Serialization.FormatVersionMinor);
            Serialization.SEALHeader header = new Serialization.SEALHeader();
            Assert.AreEqual(Serialization.FormatVersionMajor, header.VersionMajor);
            Assert.AreEqual(Serialization.FormatVersionMinor, header.VersionMinor);

            static Serialization.SEALHeader HeaderOf(Action<Stream> save)
            {
                using MemoryStream mem = new MemoryStream();
                save(mem);
                mem.Seek(offset: 0, loc: SeekOrigin.Begin);
                Serialization.SEALHeader loaded = new Serialization.SEALHeader();
                Serialization.LoadHeader(mem, loaded);
                Assert.AreEqual(Serialization.FormatVersionMajor, loaded.VersionMajor);
                return loaded;
            }

            // NTT-form ciphertexts (BGV, CKKS) use format version 4.1; everything else uses 4.0
            foreach (SEALContext context in new[] { GlobalContext.BFVContext, GlobalContext.BGVContext, GlobalContext.CKKSContext })
            {
                KeyGenerator keygen = new KeyGenerator(context);
                keygen.CreatePublicKey(out PublicKey publicKey);
                keygen.CreateRelinKeys(out RelinKeys relinKeys);
                Encryptor encryptor = new Encryptor(context, publicKey);
                Ciphertext cipher = new Ciphertext();
                encryptor.EncryptZero(cipher);

                byte cipherMinor = (byte)(cipher.IsNTTForm ? 1 : 0);
                Assert.AreEqual(context.KeyContextData.Parms.Scheme != SchemeType.BFV, cipher.IsNTTForm);
                Assert.AreEqual(cipherMinor, HeaderOf(s => cipher.Save(s, ComprModeType.None)).VersionMinor);
                Assert.AreEqual((byte)6, HeaderOf(s => cipher.Save(s, ComprModeType.BitPack)).VersionMinor);
                Assert.AreEqual(Serialization.FormatVersionMinor, HeaderOf(s => publicKey.Save(s, ComprModeType.None)).VersionMinor);
                Assert.AreEqual((byte)6, HeaderOf(s => publicKey.Save(s, ComprModeType.BitPack)).VersionMinor);
                Assert.AreEqual(Serialization.FormatVersionMinor, HeaderOf(s => relinKeys.Save(s, ComprModeType.None)).VersionMinor);
                Assert.AreEqual((byte)6, HeaderOf(s => relinKeys.Save(s, ComprModeType.BitPack)).VersionMinor);
                Assert.AreEqual(Serialization.FormatVersionMinor, HeaderOf(s => keygen.SecretKey.Save(s, ComprModeType.None)).VersionMinor);
                Assert.AreEqual((byte)6, HeaderOf(s => keygen.SecretKey.Save(s, ComprModeType.BitPack)).VersionMinor);
                Assert.AreEqual(Serialization.FormatVersionMinor, HeaderOf(s => context.KeyContextData.Parms.Save(s, ComprModeType.None)).VersionMinor);
            }
        }
        [TestMethod]
        public void SEALHeaderUpgrade()
        {
            static MemoryStream Write(LegacyHeaders.SEALHeader_3_4 header_3_4)
            {
                MemoryStream mem = new MemoryStream();
                using (BinaryWriter writer = new BinaryWriter(mem, Encoding.UTF8, true))
                {
                    writer.Write(header_3_4.Magic);
                    writer.Write(header_3_4.ZeroByte);
                    writer.Write((byte)header_3_4.ComprMode);
                    writer.Write(header_3_4.Size);
                    writer.Write(header_3_4.Reserved);
                }
                mem.Seek(offset: 0, loc: SeekOrigin.Begin);
                return mem;
            }

            LegacyHeaders.SEALHeader_3_4 header_3_4 = new LegacyHeaders.SEALHeader_3_4();
            if (Serialization.IsSupportedComprMode(ComprModeType.ZLIB))
            {
                header_3_4.ComprMode = ComprModeType.ZLIB;
            }
            header_3_4.Size = 0xF1F2F3F4;
            using (MemoryStream mem = Write(header_3_4))
            {
                Serialization.SEALHeader loaded = new Serialization.SEALHeader();
                Serialization.LoadHeader(mem, loaded);
                Assert.IsTrue(Serialization.IsValidHeader(loaded));
                Assert.AreEqual(header_3_4.ComprMode, loaded.ComprMode);
                Assert.AreEqual((ulong)header_3_4.Size, loaded.Size);
            }
            using (MemoryStream mem = Write(header_3_4))
            {
                // No upgrade requested
                Serialization.SEALHeader loaded = new Serialization.SEALHeader();
                Serialization.LoadHeader(mem, loaded, false);
                Assert.IsFalse(Serialization.IsValidHeader(loaded));
            }

            // Data without the magic number and zero byte of a 3.4 header is not upgraded
            LegacyHeaders.SEALHeader_3_4 badMagic = new LegacyHeaders.SEALHeader_3_4();
            badMagic.Set(header_3_4);
            badMagic.Magic = 0x1234;
            LegacyHeaders.SEALHeader_3_4 badZeroByte = new LegacyHeaders.SEALHeader_3_4();
            badZeroByte.Set(header_3_4);
            badZeroByte.ZeroByte = 1;
            foreach (LegacyHeaders.SEALHeader_3_4 bad in new[] { badMagic, badZeroByte })
            {
                using (MemoryStream mem = Write(bad))
                {
                    Serialization.SEALHeader loaded = new Serialization.SEALHeader();
                    Serialization.LoadHeader(mem, loaded);
                    Assert.IsFalse(Serialization.IsValidHeader(loaded));
                }
            }
        }
        [TestMethod]
        public void ExceptionsTest()
        {
            {
                SEALContext context = GlobalContext.BFVContext;
                Ciphertext cipher = new Ciphertext();

                using (MemoryStream mem = new MemoryStream())
                {
                    KeyGenerator keygen = new KeyGenerator(context);
                    keygen.CreatePublicKey(out PublicKey publicKey);
                    Encryptor encryptor = new Encryptor(context, publicKey);

                    Plaintext plain = new Plaintext("2x^3 + 4x^2 + 5x^1 + 6");
                    encryptor.Encrypt(plain, cipher);
                    cipher.Save(mem);
                    mem.Seek(offset: 8, loc: SeekOrigin.Begin);
                    BinaryWriter writer = new BinaryWriter(mem, Encoding.UTF8, true);
                    writer.Write((ulong)0x80000000);

                    mem.Seek(offset: 0, loc: SeekOrigin.Begin);
                    Utilities.AssertThrows<InvalidOperationException>(() => cipher.Load(context, mem));
                }
            }
            {
                SEALContext context = GlobalContext.BGVContext;
                Ciphertext cipher = new Ciphertext();

                using (MemoryStream mem = new MemoryStream())
                {
                    KeyGenerator keygen = new KeyGenerator(context);
                    keygen.CreatePublicKey(out PublicKey publicKey);
                    Encryptor encryptor = new Encryptor(context, publicKey);

                    Plaintext plain = new Plaintext("2x^3 + 4x^2 + 5x^1 + 6");
                    encryptor.Encrypt(plain, cipher);
                    cipher.Save(mem);
                    mem.Seek(offset: 8, loc: SeekOrigin.Begin);
                    BinaryWriter writer = new BinaryWriter(mem, Encoding.UTF8, true);
                    writer.Write((ulong)0x80000000);

                    mem.Seek(offset: 0, loc: SeekOrigin.Begin);
                    Utilities.AssertThrows<InvalidOperationException>(() => cipher.Load(context, mem));
                }
            }
        }

        [TestMethod]
        public void TruncatedStreamLoadTest()
        {
            SEALContext context = GlobalContext.BFVContext;

            // A bare 16-byte header claiming a near-int.MaxValue size must be rejected before
            // allocating a buffer of that size.
            using (MemoryStream mem = new MemoryStream())
            {
                Serialization.SEALHeader header = new Serialization.SEALHeader();
                header.ComprMode = ComprModeType.None;
                header.Size = 0x7FFFFFC7;
                Serialization.SaveHeader(header, mem);
                mem.Seek(offset: 0, loc: SeekOrigin.Begin);

                Ciphertext cipher = new Ciphertext();
                Utilities.AssertThrows<EndOfStreamException>(() => cipher.Load(context, mem));
            }

            // A truncated body whose header still claims the full size must throw rather than hand
            // native code a length past the end of the read buffer.
            {
                KeyGenerator keygen = new KeyGenerator(context);
                keygen.CreatePublicKey(out PublicKey publicKey);
                Encryptor encryptor = new Encryptor(context, publicKey);

                Ciphertext cipher = new Ciphertext();
                Plaintext plain = new Plaintext("2x^3 + 4x^2 + 5x^1 + 6");
                encryptor.Encrypt(plain, cipher);

                byte[] full;
                using (MemoryStream mem = new MemoryStream())
                {
                    cipher.Save(mem);
                    full = mem.ToArray();
                }

                byte[] truncated = new byte[full.Length - 8];
                Array.Copy(full, truncated, truncated.Length);
                using (MemoryStream mem = new MemoryStream(truncated))
                {
                    Ciphertext loaded = new Ciphertext();
                    Utilities.AssertThrows<EndOfStreamException>(() => loaded.Load(context, mem));
                }
            }
        }
    }
}
