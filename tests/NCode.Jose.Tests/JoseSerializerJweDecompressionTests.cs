// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Exceptions;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

/// <summary>
/// Proves that decrypting a compressed JWE refuses a payload that decompresses past
/// <see cref="JoseSerializerOptions.MaxDecompressedSizeBytes"/>, or that is not valid compressed data, with a
/// <see cref="JoseDecompressionException"/>, in the compact and the JSON serializations.
/// </summary>
public sealed class JoseSerializerJweDecompressionTests : IAsyncLifetime
{
    private const int MaxDecompressedSizeBytes = 4096;

    /// <summary>
    /// Builds a compact JWE by hand, encrypted with <c>dir</c> and <c>A128GCM</c> under a protected header that names
    /// <c>DEF</c>, whose plaintext is the payload's own bytes, so the recipient inflates bytes that were never
    /// compressed. The serializer refuses to write such a token: it writes <c>zip</c> only when it compresses.
    /// </summary>
    /// <param name="keyBytes">The 16 bytes of the content key, which the recipient's symmetric key holds.</param>
    /// <param name="payload">The payload, encrypted as it is.</param>
    /// <returns>The compact JWE.</returns>
    private static string EncryptUncompressedUnderDeflateHeader(byte[] keyBytes, string payload)
    {
        var headerJson = """{"alg":"dir","enc":"A128GCM","zip":"DEF"}"""u8;
        var header = BinaryTextEncoding.EncodeToString(
            headerJson,
            BinaryTextFormat.Base64UrlStrict
        );
        var associatedData = SecureEncoding.ASCII.GetBytes(header);
        var plainText = SecureEncoding.UTF8.GetBytes(payload);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipherText = new byte[plainText.Length];
        var tag = new byte[16];
        using var aesGcm = new AesGcm(keyBytes, tag.Length);
        aesGcm.Encrypt(nonce, plainText, cipherText, tag, associatedData);

        var encodedNonce = BinaryTextEncoding.EncodeToString(
            nonce,
            BinaryTextFormat.Base64UrlStrict
        );
        var encodedCipherText = BinaryTextEncoding.EncodeToString(
            cipherText,
            BinaryTextFormat.Base64UrlStrict
        );
        var encodedTag = BinaryTextEncoding.EncodeToString(tag, BinaryTextFormat.Base64UrlStrict);
        return $"{header}..{encodedNonce}.{encodedCipherText}.{encodedTag}";
    }

    private ServiceProvider ServiceProvider { get; }

    public JoseSerializerJweDecompressionTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.Configure<JoseSerializerOptions>(options =>
            options.MaxDecompressedSizeBytes = MaxDecompressedSizeBytes
        );
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    private IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    #region Scaffolding

    /// <summary>
    /// Creates a symmetric key of 16 random bytes.
    /// </summary>
    /// <returns>The key.</returns>
    private SecretKey CreateSymmetricKey()
    {
        var keyBytes = RandomNumberGenerator.GetBytes(16);
        return CreateSymmetricKey(keyBytes);
    }

    /// <summary>
    /// Creates a symmetric key of the given bytes.
    /// </summary>
    /// <param name="keyBytes">The bytes of the key.</param>
    /// <returns>The key.</returns>
    private SecretKey CreateSymmetricKey(byte[] keyBytes) =>
        SecretKeyFactory.CreateSymmetric(new KeyMetadata { KeyId = "sym" }, keyBytes);

    // The key itself is the content key ("dir") for A128GCM, so each test needs only one symmetric key.
    private JoseEncryptionCredentials CreateCredentials(
        SecretKey secretKey,
        CompressionAlgorithm? compressionAlgorithm
    )
    {
        Assert.True(
            Algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.Direct,
                out var keyManagement
            )
        );
        Assert.True(
            Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes128Gcm,
                out var contentEncryption
            )
        );
        return new JoseEncryptionCredentials(
            secretKey,
            keyManagement,
            contentEncryption,
            compressionAlgorithm
        );
    }

    private ValueTask<string> EncryptCompressedAsync(
        SecretKey secretKey,
        string payload,
        JoseSerializationFormat format,
        CancellationToken cancellationToken
    )
    {
        Assert.True(
            Algorithms.TryGetCompressionAlgorithm(
                AlgorithmNames.Compression.Deflate,
                out var deflate
            )
        );
        var credentials = CreateCredentials(secretKey, deflate);
        var options = new JoseEncryptionParameters(credentials) { Format = format };
        return JoseSerializer.CreateEncoder(options).EncodeAsync(payload, cancellationToken);
    }

    #endregion

    #region DecodeAsync Tests

    [Fact]
    public async Task DecodeAsync_WhenPayloadDecompressesToTheLimit_ReturnsThePayload()
    {
        var secretKey = CreateSymmetricKey();
        var payload = new string('x', MaxDecompressedSizeBytes);
        var token = await EncryptCompressedAsync(
            secretKey,
            payload,
            JoseSerializationFormat.Compact,
            CancellationToken.None
        );

        var result = await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None);

        Assert.Equal(payload, result);
    }

    [Fact]
    public async Task DecodeAsync_WhenCompactPayloadDecompressesPastTheLimit_ThrowsJoseDecompressionException()
    {
        var secretKey = CreateSymmetricKey();
        var payload = new string('x', MaxDecompressedSizeBytes + 1);
        var token = await EncryptCompressedAsync(
            secretKey,
            payload,
            JoseSerializationFormat.Compact,
            CancellationToken.None
        );

        var exception = await Assert.ThrowsAsync<JoseDecompressionException>(async () =>
            await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None)
        );

        Assert.Equal(
            "The decompressed JWE payload is larger than 4096 bytes, the limit that JoseSerializerOptions.MaxDecompressedSizeBytes sets.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenJsonPayloadDecompressesPastTheLimit_ThrowsJoseDecompressionException()
    {
        var secretKey = CreateSymmetricKey();
        var payload = new string('x', MaxDecompressedSizeBytes + 1);
        var token = await EncryptCompressedAsync(
            secretKey,
            payload,
            JoseSerializationFormat.Flattened,
            CancellationToken.None
        );

        // The exact type proves that the recipient loop of the JSON serialization doesn't fold the failure into its
        // "None of the JWE recipients could be decrypted" error.
        await Assert.ThrowsAsync<JoseDecompressionException>(async () =>
            await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenCompressedDataIsNotValid_ThrowsJoseDecompressionException()
    {
        var keyBytes = RandomNumberGenerator.GetBytes(16);
        // U+0007 is the byte 0x07, which sets BFINAL and the reserved block type 11 (RFC 1951 section 3.2.3), which every
        // inflater refuses.
        var token = EncryptUncompressedUnderDeflateHeader(keyBytes, "\u0007");
        var secretKey = CreateSymmetricKey(keyBytes);

        var exception = await Assert.ThrowsAsync<JoseDecompressionException>(async () =>
            await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None)
        );

        Assert.IsType<InvalidDataException>(exception.InnerException);
    }

    #endregion
}
