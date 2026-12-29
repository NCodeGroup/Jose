// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public class CoseEncrypt0Tests
{
    private const string Iv = "02D1F7E6F26C43D4868D87CE";

    /// <summary>
    /// The Base IV of <see cref="CoseVectors.PartialIvEncrypt0"/>.
    /// </summary>
    private const string BaseIv = "89F52F65A1C5809300000000";

    /// <summary>
    /// The Partial IV of <see cref="CoseVectors.PartialIvEncrypt0"/>.
    /// </summary>
    private const string PartialIv = "61A7";

    private static byte[] Hex(string hex) => CoseTestKeys.Hex(hex);

    private static byte[] Content { get; } = Hex(CoseTestKeys.Content);

    private static CoseDecryptionParameters Parameters(params SecretKey[] keys) =>
        new() { ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm], Keys = keys };

    private static string FailureCode(Action action) =>
        Assert.Throws<CoseException>(action).FailureCode;

    /// <summary>
    /// Decodes optional hexadecimal.
    /// </summary>
    /// <param name="hex">The hexadecimal, or <c>null</c>.</param>
    /// <returns>The bytes, or <c>null</c> when <paramref name="hex"/> is <c>null</c>.</returns>
    private static ReadOnlyMemory<byte>? OptionalHex(string? hex)
    {
        if (hex is null)
            return null;

        return Hex(hex);
    }

    /// <summary>
    /// Creates the parameters of an A128GCM decryption with a Base IV.
    /// </summary>
    /// <param name="baseIv">The Base IV, in hexadecimal.</param>
    /// <param name="key">The key.</param>
    /// <returns>The parameters.</returns>
    private static CoseDecryptionParameters PartialIvParameters(string baseIv, SecretKey key) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            Keys = [key],
            BaseIv = Hex(baseIv),
        };

    #region EncodeEncrypt0 Tests

    [Fact]
    public async Task EncodeEncrypt0_AesGcmExample_ProducesTheVectorBytesAndDecrypts()
    {
        var random = new QueueRandomSource();
        random.Enqueue(Iv);
        await using var host = new CoseTestHost(randomSource: random);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters()
        );

        Assert.Equal(
            CoseVectors.V11Encrypt0,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        var decrypted = host.Serializer.Decrypt(encoded, Parameters(key));
        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Equal(CoseMessageType.Encrypt0, decrypted.MessageType);
        Assert.Same(key, decrypted.Key);
    }

    [Fact]
    public async Task EncodeEncrypt0_PartialIv_ProducesTheVectorBytesWithoutARandomIv()
    {
        var random = new QueueRandomSource();
        await using var host = new CoseTestHost(randomSource: random);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters { BaseIv = Hex(BaseIv), PartialIv = Hex(PartialIv) }
        );

        Assert.Equal(
            CoseVectors.PartialIvEncrypt0,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    [Theory]
    [InlineData(null, PartialIv)]
    [InlineData(BaseIv, null)]
    [InlineData("89F52F65A1C58093000000", PartialIv)]
    [InlineData(BaseIv, "")]
    [InlineData(BaseIv, "0089F52F65A1C5809300000000")]
    public async Task EncodeEncrypt0_BaseIvAndPartialIvThatMakeNoNonce_Throws(
        string? baseIv,
        string? partialIv
    )
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var parameters = new CoseEncodingParameters
        {
            BaseIv = OptionalHex(baseIv),
            PartialIv = OptionalHex(partialIv),
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                parameters
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task EncodeEncrypt0_KeyOfAnotherSize_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                new CoseEncodingParameters()
            )
        );

        Assert.Equal("credentials", exception.ParamName);
    }

    [Fact]
    public async Task EncodeEncrypt0_DetachedCiphertext_RoundTrips()
    {
        var random = new QueueRandomSource();
        random.Enqueue(Iv);
        random.Enqueue(Iv);
        await using var host = new CoseTestHost(randomSource: random);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "k");
        var credentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm);
        var full = host.Serializer.EncodeEncrypt0(
            Content,
            credentials,
            new CoseEncodingParameters { ExternalAad = Hex("AABB") }
        );
        var detached = host.Serializer.EncodeEncrypt0(
            Content,
            credentials,
            new CoseEncodingParameters { DetachContent = true, ExternalAad = Hex("AABB") }
        );

        Assert.True(host.Serializer.Inspect(detached, null).IsContentDetached);
        Assert.Equal(
            CoseFailureCodes.DetachedContent,
            FailureCode(() => host.Serializer.Decrypt(detached, Parameters(key)))
        );
        var decrypted = host.Serializer.Decrypt(
            detached,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                Keys = [key],
                ExternalAad = Hex("AABB"),
                DetachedContent = CoseTestCbor.ReadContent(full),
            }
        );
        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task EncodeEncrypt0_SignatureAlgorithm_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.Es256),
                new CoseEncodingParameters()
            )
        );

        Assert.Equal("credentials", exception.ParamName);
    }

    [Fact]
    public async Task EncodeEncrypt0_AsymmetricKey_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                new CoseEncodingParameters()
            )
        );

        Assert.Equal("credentials", exception.ParamName);
    }

    [Fact]
    public async Task EncodeEncrypt0_CallerAlgorithmHeader_ThrowsNamingParameters()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var options = new CoseEncodingParameters
        {
            ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.Algorithm] = CoseValue.FromInt64(1),
            },
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                options
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion

    #region Decrypt Tests

    [Fact]
    public async Task Decrypt_NoValidAlgorithms_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.Decrypt(
                Hex(CoseVectors.V11Encrypt0),
                new CoseDecryptionParameters { ValidAlgorithms = [], Keys = [key] }
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task Decrypt_NegativeClockSkew_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.Decrypt(
                Hex(CoseVectors.V11Encrypt0),
                new CoseDecryptionParameters
                {
                    ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                    Keys = [key],
                    ClockSkew = TimeSpan.FromSeconds(-1),
                }
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task Decrypt_PaddedContentAlgorithm_ReturnsTheContent()
    {
        const int identifier = -65537;
        await using var host = new CoseTestHost(
            extraAlgorithms:
            [
                new CoseAlgorithm
                {
                    Identifier = identifier,
                    Name = "A128CBC-HS256",
                    Kind = CoseAlgorithmKind.ContentEncryption,
                    JoseAlgorithmName = AlgorithmNames.AuthenticatedEncryption.Aes128CbcHmacSha256,
                },
            ]
        );
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);
        var algorithm = host.Algorithms.TryGet(identifier, out var binding)
            ? binding.Algorithm
            : throw new InvalidOperationException();

        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(key, algorithm),
            new CoseEncodingParameters()
        );
        var decrypted = host.Serializer.Decrypt(
            encoded,
            new CoseDecryptionParameters { ValidAlgorithms = [identifier], Keys = [key] }
        );

        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Decrypt_UnknownTag_ThrowsUnsupportedMessageType()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.UnsupportedMessageType,
            FailureCode(() =>
                host.Serializer.Decrypt(Hex(CoseVectors.V22Encrypt0UnknownTag), Parameters(key))
            )
        );
    }

    [Fact]
    public async Task Decrypt_SignedMessage_ThrowsUnsupportedMessageType()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.UnsupportedMessageType,
            FailureCode(() =>
                host.Serializer.Decrypt(Hex(CoseVectors.V2Sign1ExternalAad), Parameters(key))
            )
        );
    }

    [Fact]
    public async Task Decrypt_IntoAWriter_WritesThePlaintext()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;

        host.Serializer.Decrypt(Hex(CoseVectors.V11Encrypt0), Parameters(key), ref plaintext);

        Assert.Equal(Content, buffer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task Decrypt_IntoAWriter_ReturnsWhatDecryptedTheMessage()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;

        var decrypted = host.Serializer.Decrypt(
            Hex(CoseVectors.V11Encrypt0),
            Parameters(key),
            ref plaintext
        );

        Assert.Equal(CoseMessageType.Encrypt0, decrypted.MessageType);
        Assert.Equal(CoseAlgorithmIdentifiers.A128Gcm, decrypted.Algorithm.Identifier);
        Assert.Same(key, decrypted.Key);
        Assert.Null(decrypted.Recipient);
    }

    [Fact]
    public async Task Decrypt_IntoAWriterWhenTheFirstKeyFails_WritesOnlyThePlaintext()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var otherKey = CoseTestKeys.CreateSymmetric(
            host.KeyFactory,
            "000102030405060708090A0B0C0D0E0F"
        );
        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters()
        );
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;

        var decrypted = host.Serializer.Decrypt(encoded, Parameters(otherKey, key), ref plaintext);

        Assert.Same(key, decrypted.Key);
        Assert.Equal(Content, buffer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task Decrypt_IntoAWriterWithAChangedCiphertext_WritesNothing()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var message = Hex(CoseVectors.V11Encrypt0);
        message[^20] ^= 0x01;
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;

        Assert.Equal(
            CoseFailureCodes.DecryptionFailed,
            FailureCode(() => host.Serializer.Decrypt(message, Parameters(key), ref plaintext))
        );
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task Decrypt_IntoANullWriter_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        IBufferWriter<byte> plaintext = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            host.Serializer.Decrypt(Hex(CoseVectors.V11Encrypt0), Parameters(key), ref plaintext)
        );

        Assert.Equal("plaintext", exception.ParamName);
    }

    [Fact]
    public async Task Decrypt_ChangedCiphertext_ThrowsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var message = Hex(CoseVectors.V11Encrypt0);
        message[^20] ^= 0x01;

        Assert.Equal(
            CoseFailureCodes.DecryptionFailed,
            FailureCode(() => host.Serializer.Decrypt(message, Parameters(key)))
        );
    }

    [Fact]
    public async Task Decrypt_WithoutTheExternalAad_ThrowsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters { ExternalAad = Hex("AABB") }
        );

        Assert.Equal(
            CoseFailureCodes.DecryptionFailed,
            FailureCode(() => host.Serializer.Decrypt(encoded, Parameters(key)))
        );
        Assert.Equal(
            Content,
            host.Serializer.Decrypt(
                    encoded,
                    new CoseDecryptionParameters
                    {
                        ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                        Keys = [key],
                        ExternalAad = Hex("AABB"),
                    }
                )
                .Content.ToArray()
        );
    }

    [Fact]
    public async Task Decrypt_MissingInitializationVector_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() =>
                host.Serializer.Decrypt(
                    Hex("D08343A10101A0" + "5824" + new string('0', 72)),
                    Parameters(key)
                )
            )
        );
    }

    [Fact]
    public async Task Decrypt_InitializationVectorOfTheWrongSize_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() =>
                host.Serializer.Decrypt(
                    Hex("D08343A10101A10550" + new string('0', 32) + "5824" + new string('0', 72)),
                    Parameters(key)
                )
            )
        );
    }

    [Fact]
    public async Task Decrypt_PartialIvWithItsBaseIv_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var decrypted = host.Serializer.Decrypt(
            Hex(CoseVectors.PartialIvEncrypt0),
            PartialIvParameters(BaseIv, key)
        );

        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Decrypt_PartialIvWithoutABaseIv_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() =>
                host.Serializer.Decrypt(Hex(CoseVectors.PartialIvEncrypt0), Parameters(key))
            )
        );
    }

    [Theory]
    [InlineData("89F52F65A1C58093000000")]
    [InlineData("89F52F65A1C580930000000000")]
    public async Task Decrypt_BaseIvOfAnotherSize_ThrowsInvalidHeader(string baseIv)
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() =>
                host.Serializer.Decrypt(
                    Hex(CoseVectors.PartialIvEncrypt0),
                    PartialIvParameters(baseIv, key)
                )
            )
        );
    }

    [Theory]
    [InlineData("40")]
    [InlineData("4D" + "00000000000000000000000000")]
    [InlineData("01")]
    public async Task Decrypt_PartialIvThatMakesNoNonce_ThrowsInvalidHeader(string partialIv)
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var message = Hex("D08343A10101A106" + partialIv + "5824" + new string('0', 72));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => host.Serializer.Decrypt(message, PartialIvParameters(BaseIv, key)))
        );
    }

    [Fact]
    public async Task Decrypt_IvWithABaseIv_UsesTheIv()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var decrypted = host.Serializer.Decrypt(
            Hex(CoseVectors.V11Encrypt0),
            PartialIvParameters(BaseIv, key)
        );

        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Decrypt_IvAndPartialIv_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        var message = Hex(
            "D08343A10101A2054C" + Iv + "06" + "42" + PartialIv + "5824" + new string('0', 72)
        );

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => host.Serializer.Decrypt(message, PartialIvParameters(BaseIv, key)))
        );
    }

    [Fact]
    public async Task Decrypt_CiphertextShorterThanTheTag_ThrowsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.DecryptionFailed,
            FailureCode(() =>
                host.Serializer.Decrypt(
                    Hex("D08343A10101A1054C" + Iv + "4F" + new string('0', 30)),
                    Parameters(key)
                )
            )
        );
    }

    [Fact]
    public async Task Decrypt_KeyWithTheSignatureUse_ThrowsKeyNotFound()
    {
        await using var host = new CoseTestHost();
        var key = host.KeyFactory.CreateSymmetric(
            new KeyMetadata { Use = SecretKeyUses.Signature },
            Hex(CoseTestKeys.AesKey)
        );

        Assert.Equal(
            CoseFailureCodes.KeyNotFound,
            FailureCode(() =>
                host.Serializer.Decrypt(Hex(CoseVectors.V11Encrypt0), Parameters(key))
            )
        );
    }

    [Fact]
    public async Task Decrypt_AlgorithmNotPermitted_Throws()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        Assert.Equal(
            CoseFailureCodes.AlgorithmNotPermitted,
            FailureCode(() =>
                host.Serializer.Decrypt(
                    Hex(CoseVectors.V11Encrypt0),
                    new CoseDecryptionParameters
                    {
                        ValidAlgorithms = [CoseAlgorithmIdentifiers.A256Gcm],
                        Keys = [key],
                    }
                )
            )
        );
    }

    #endregion
}
