// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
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

    private SecretKey CreateSymmetricKey()
    {
        var bytes = RandomNumberGenerator.GetBytes(16);
        return SecretKeyFactory.CreateSymmetric(new KeyMetadata { KeyId = "sym" }, bytes);
    }

    // The key itself is the content key ("dir") for A128GCM, so each test needs only one symmetric key.
    private JoseEncryptionCredentials CreateCredentials(
        SecretKey secretKey,
        CompressionAlgorithm? compressionAlgorithm
    )
    {
        Assert.True(
            Algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmCodes.KeyManagement.Direct,
                out var keyManagement
            )
        );
        Assert.True(
            Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmCodes.AuthenticatedEncryption.Aes128Gcm,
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
                AlgorithmCodes.Compression.Deflate,
                out var deflate
            )
        );
        var credentials = CreateCredentials(secretKey, deflate);
        var options = new JoseEncryptionOptions(credentials) { Format = format };
        return JoseSerializer.CreateEncoder(options).EncodeAsync(payload, cancellationToken);
    }

    // Encrypts the payload as it is, under a protected header that names DEF, so the decrypted plaintext is the payload's
    // own bytes and the recipient inflates them.
    private ValueTask<string> EncryptUncompressedUnderDeflateHeaderAsync(
        SecretKey secretKey,
        string payload,
        CancellationToken cancellationToken
    )
    {
        var credentials = CreateCredentials(secretKey, null);
        var options = new JoseEncryptionOptions(credentials)
        {
            ProtectedHeaders =
            [
                new KeyValuePair<string, object>(
                    JoseClaimNames.Header.Zip,
                    AlgorithmCodes.Compression.Deflate
                ),
            ],
        };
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
        var secretKey = CreateSymmetricKey();
        // U+0007 is the byte 0x07, which sets BFINAL and the reserved block type 11 (RFC 1951 section 3.2.3), which every
        // inflater refuses.
        var token = await EncryptUncompressedUnderDeflateHeaderAsync(
            secretKey,
            "\u0007",
            CancellationToken.None
        );

        var exception = await Assert.ThrowsAsync<JoseDecompressionException>(async () =>
            await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None)
        );

        Assert.IsType<InvalidDataException>(exception.InnerException);
    }

    #endregion
}
