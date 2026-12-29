// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Jose.Algorithms.KeyManagement;
using ControlAesKeyWrap = Jose.AesKeyWrap;

namespace NCode.Jose.Tests.Algorithms.KeyManagement;

public class DefaultAesKeyWrapTests
{
    private DefaultAesKeyWrap AesKeyWrap { get; } = new();

    [Fact]
    public void LegalCekByteSizes_ReturnsExpected()
    {
        var result = Assert.Single(AesKeyWrap.LegalCekByteSizes);
        Assert.Equal(16, result.MinSize);
        Assert.Equal(int.MaxValue, result.MaxSize);
        Assert.Equal(8, result.SkipSize);
    }

    [Theory]
    [InlineData(16, 24, 2)]
    [InlineData(16 + 8, 24 + 8, 3)]
    [InlineData(16 + 16, 24 + 16, 4)]
    [InlineData(16 + 24, 24 + 24, 5)]
    public void GetCipherTextSizeBytes_WhenGivenValidSizes_ReturnsExpected(
        int contentKeySizeBytes,
        int expectedResult,
        int expectedBlocks
    )
    {
        var result = DefaultAesKeyWrap.GetCipherTextSizeBytes(contentKeySizeBytes, out var blocks);
        Assert.Equal(expectedResult, result);
        Assert.Equal(expectedBlocks, blocks);
    }

    [Fact]
    public void GetCipherTextSizeBytes_WhenCekTooSmall_Throws()
    {
        const int contentKeySizeBytes = 16 - 1;

        var exception = Assert.Throws<JoseException>(() =>
            DefaultAesKeyWrap.GetCipherTextSizeBytes(contentKeySizeBytes, out _)
        );

        Assert.Equal("The CEK must be at least 128 bits.", exception.Message);
    }

    [Fact]
    public void GetCipherTextSizeBytes_WhenCekInvalid_Throws()
    {
        const int contentKeySizeBytes = 16 + 1;

        var exception = Assert.Throws<JoseException>(() =>
            DefaultAesKeyWrap.GetCipherTextSizeBytes(contentKeySizeBytes, out _)
        );

        Assert.Equal("The CEK must be a multiple of 64 bits.", exception.Message);
    }

    [Theory]
    [InlineData(16, 8, 1)]
    [InlineData(16 + 8, 8 + 8, 2)]
    [InlineData(16 + 16, 8 + 16, 3)]
    [InlineData(16 + 24, 8 + 24, 4)]
    public void GetUnwrapKeySizeBytes_WhenGivenValidSizes_ReturnsExpected(
        int encryptedContentKeySizeBytes,
        int expectedResult,
        int expectedBlocks
    )
    {
        var result = DefaultAesKeyWrap.GetUnwrapKeySizeBytes(
            encryptedContentKeySizeBytes,
            out var blocks
        );
        Assert.Equal(expectedResult, result);
        Assert.Equal(expectedBlocks, blocks);
    }

    [Theory]
    [InlineData(16, 16)]
    [InlineData(16, 16 + 8)]
    [InlineData(16, 16 + 16)]
    [InlineData(16, 16 + 24)]
    [InlineData(24, 16)]
    [InlineData(24, 16 + 8)]
    [InlineData(24, 16 + 16)]
    [InlineData(24, 16 + 24)]
    [InlineData(32, 16)]
    [InlineData(32, 16 + 8)]
    [InlineData(32, 16 + 16)]
    [InlineData(32, 16 + 24)]
    public void RoundTrip_EncryptsAndDecrypts(int kekSizeBytes, int cekSizeBytes)
    {
        Span<byte> kek = new byte[kekSizeBytes];
        Span<byte> cek = new byte[cekSizeBytes];
        Span<byte> encryptedCek = new byte[cekSizeBytes + 8];

        var encryptedCekWriter = encryptedCek.GetFixedBufferWriter();
        AesKeyWrap.WrapKey(kek, cek, ref encryptedCekWriter);
        Assert.Equal(cekSizeBytes + 8, encryptedCekWriter.WrittenCount);

        var controlResult = ControlAesKeyWrap.Unwrap(encryptedCek.ToArray(), kek.ToArray());
        Assert.Equal(controlResult, cek.ToArray());

        var decryptedCekWriter = cek.GetFixedBufferWriter();
        AesKeyWrap.UnwrapKey(kek, encryptedCek, ref decryptedCekWriter);
        Assert.Equal(cekSizeBytes, decryptedCekWriter.WrittenCount);
        Assert.Equal(controlResult, cek.ToArray());
    }

    // RFC 3394 §4.1 to §4.6: KEK, key data, ciphertext
    public static TheoryData<string, string, string> Rfc3394Vectors { get; } =
        new()
        {
            {
                "000102030405060708090A0B0C0D0E0F",
                "00112233445566778899AABBCCDDEEFF",
                "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"
            },
            {
                "000102030405060708090A0B0C0D0E0F1011121314151617",
                "00112233445566778899AABBCCDDEEFF",
                "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"
            },
            {
                "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
                "00112233445566778899AABBCCDDEEFF",
                "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"
            },
            {
                "000102030405060708090A0B0C0D0E0F1011121314151617",
                "00112233445566778899AABBCCDDEEFF0001020304050607",
                "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"
            },
            {
                "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
                "00112233445566778899AABBCCDDEEFF0001020304050607",
                "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"
            },
            {
                "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
                "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
                "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"
            },
        };

    [Theory]
    [MemberData(nameof(Rfc3394Vectors))]
    public void WrapKey_WhenGivenRfc3394Vector_WritesItsCiphertext(
        string kekHex,
        string keyDataHex,
        string ciphertextHex
    )
    {
        var kek = BinaryTextEncoding.DecodeToArray(kekHex, BinaryTextFormat.HexUpper);
        var keyData = BinaryTextEncoding.DecodeToArray(keyDataHex, BinaryTextFormat.HexUpper);
        var expected = BinaryTextEncoding.DecodeToArray(ciphertextHex, BinaryTextFormat.HexUpper);
        var ciphertext = new byte[expected.Length];

        var writer = ciphertext.AsSpan().GetFixedBufferWriter();
        AesKeyWrap.WrapKey(kek, keyData, ref writer);

        Assert.Equal(expected.Length, writer.WrittenCount);
        Assert.Equal(expected, ciphertext);
    }

    [Theory]
    [MemberData(nameof(Rfc3394Vectors))]
    public void UnwrapKey_WhenGivenRfc3394Vector_WritesItsKeyData(
        string kekHex,
        string keyDataHex,
        string ciphertextHex
    )
    {
        var kek = BinaryTextEncoding.DecodeToArray(kekHex, BinaryTextFormat.HexUpper);
        var expected = BinaryTextEncoding.DecodeToArray(keyDataHex, BinaryTextFormat.HexUpper);
        var ciphertext = BinaryTextEncoding.DecodeToArray(ciphertextHex, BinaryTextFormat.HexUpper);
        var keyData = new byte[expected.Length];

        var writer = keyData.AsSpan().GetFixedBufferWriter();
        AesKeyWrap.UnwrapKey(kek, ciphertext, ref writer);

        Assert.Equal(expected.Length, writer.WrittenCount);
        Assert.Equal(expected, keyData);
    }

    [Fact]
    public void UnwrapKey_WhenCiphertextIsAltered_Throws()
    {
        var kek = BinaryTextEncoding.DecodeToArray(
            "000102030405060708090A0B0C0D0E0F",
            BinaryTextFormat.HexUpper
        );
        var ciphertext = BinaryTextEncoding.DecodeToArray(
            "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
            BinaryTextFormat.HexUpper
        );
        ciphertext[^1] ^= 0x01;
        var keyData = new byte[16];

        var exception = Assert.Throws<JoseEncryptionException>(() =>
        {
            var writer = keyData.AsSpan().GetFixedBufferWriter();
            AesKeyWrap.UnwrapKey(kek, ciphertext, ref writer);
        });

        Assert.Equal(
            "Failed to decrypt the encrypted content encryption key (CEK). DefaultIV doesn't match.",
            exception.Message
        );
    }

    [Theory]
    [InlineData(0, "Encrypted KEK must be at least 128 bits.")]
    [InlineData(8, "Encrypted KEK must be at least 128 bits.")]
    [InlineData(20, "Encrypted KEK must be a multiple of 64 bits.")]
    // See ADR-1744: a malformed wrapped key throws a JoseException, never an InvalidOperationException.
    public void UnwrapKey_WhenCiphertextIsMalformed_ThrowsJoseException(
        int ciphertextSizeBytes,
        string expectedMessage
    )
    {
        var kek = new byte[16];
        var ciphertext = new byte[ciphertextSizeBytes];
        var keyData = new byte[32];

        var exception = Assert.Throws<JoseException>(() =>
        {
            var writer = keyData.AsSpan().GetFixedBufferWriter();
            AesKeyWrap.UnwrapKey(kek, ciphertext, ref writer);
        });

        Assert.Equal(expectedMessage, exception.Message);
    }
}
