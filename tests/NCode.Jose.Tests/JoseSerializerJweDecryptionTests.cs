// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;
using Nerdbank.Streams;

namespace NCode.Jose.Tests;

/// <summary>
/// Proves that a failed key unwrap is indistinguishable from a failed authentication tag (RFC 7516 §11.5): both fail
/// with the same exception type and message, and neither carries an inner exception. Also proves that decryption rents
/// the decrypted plaintext from the secure pool, pinned and zeroed on return (ADR-1567 decision 3).
/// </summary>
public sealed class JoseSerializerJweDecryptionTests : IAsyncLifetime, IDisposable
{
    private const string Payload = "the payload";

    private static string LargePayload { get; } = new('x', 2 * SecureMemoryPool<byte>.PageSize);

    private static RemoteDecryptionAlgorithm RsaOaep256Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = AlgorithmNames.KeyManagement.RsaOaep256,
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };

    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);
    private RSA Rsa { get; } = RSA.Create(2048);
    private ServiceProvider ServiceProvider { get; }

    public JoseSerializerJweDecryptionTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    private IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    public void Dispose()
    {
        Rsa.Dispose();
        MockRepository.Verify();
    }

    #region Scaffolding

    private SecretKey CreateRsaKey() =>
        SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "rsa" }, Rsa);

    private SecretKey CreateSymmetricKey(int bitCount)
    {
        var bytes = RandomNumberGenerator.GetBytes(bitCount / 8);
        return SecretKeyFactory.CreateSymmetric(new KeyMetadata { KeyId = "sym" }, bytes);
    }

    // The remote key holds the public half of the local key, so the decryptor mock stands for the service that holds the private half.
    private SecretKey CreateRemoteRsaKey(Mock<IRemoteKeyDecryptor> decryptor) =>
        SecretKeyFactory.CreateRsaRemote(
            new KeyMetadata { KeyId = "remote-rsa" },
            Rsa.ExportSubjectPublicKeyInfo(),
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [new(typeof(IRemoteKeyDecryptor), decryptor.Object)]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "remote-key-1"),
                Algorithm = RsaOaep256Row,
            }
        );

    private ValueTask<string> EncryptAsync(
        SecretKey secretKey,
        string keyManagementName,
        CancellationToken cancellationToken
    )
    {
        Assert.True(
            Algorithms.TryGetKeyManagementAlgorithm(keyManagementName, out var keyManagement)
        );
        Assert.True(
            Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes128Gcm,
                out var contentEncryption
            )
        );
        var credentials = new JoseEncryptionCredentials(
            secretKey,
            keyManagement,
            contentEncryption,
            null
        );
        return JoseSerializer
            .CreateEncoder(new JoseEncryptionParameters(credentials))
            .EncodeAsync(Payload, cancellationToken);
    }

    // Replaces one segment of a compact JWE: 1 is the encrypted key, 4 the authentication tag.
    private static string ReplaceSegment(string token, int index, Func<byte[], byte[]> change)
    {
        var segments = token.Split('.');
        var bytes = BinaryTextEncoding.DecodeToArray(
            segments[index],
            BinaryTextFormat.Base64UrlStrict
        );
        segments[index] = BinaryTextEncoding.EncodeToString(
            change(bytes),
            BinaryTextFormat.Base64UrlStrict
        );
        return string.Join('.', segments);
    }

    private static byte[] FlipFirstBit(byte[] bytes)
    {
        var copy = bytes.ToArray();
        copy[0] ^= 0x01;
        return copy;
    }

    private async ValueTask AssertUniformFailureAsync(
        string token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    )
    {
        var exception = await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(token, secretKey, cancellationToken)
        );

        Assert.Equal("Failed to decrypt the JWE.", exception.Message);
        Assert.Null(exception.InnerException);
    }

    // Encrypts LargePayload with the key itself as the content key ("dir"), so the encrypted key is empty and the only
    // sensitive rental above SecureMemoryPool<byte>.PageSize bytes that decoding it makes is the decrypted plaintext's.
    private ValueTask<string> EncryptLargePayloadDirectAsync(
        SecretKey secretKey,
        JoseSerializationFormat format,
        CancellationToken cancellationToken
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
        var recipient = new JoseRecipientParameters(
            new JoseKeyManagementCredentials(secretKey, keyManagement)
        );
        var options = new JoseEncryptionParameters(contentEncryption)
        {
            Format = format,
            Recipients = [recipient],
        };
        return JoseSerializer.CreateEncoder(options).EncodeAsync(LargePayload, cancellationToken);
    }

    // The secure pool's rentals counter is process-wide and tests run in parallel, so the listener keeps only the
    // rentals that this call's own async flow makes, which the AsyncLocal marks. Each item is a rental's source, which
    // is "unpooled" for a buffer above SecureMemoryPool<byte>.PageSize bytes (NCode.Buffers' BufferMetrics).
    private static async ValueTask<IReadOnlyCollection<string?>> RecordSecurePoolRentalSourcesAsync(
        Func<CancellationToken, ValueTask> action,
        CancellationToken cancellationToken
    )
    {
        var inThisFlow = new AsyncLocal<bool>();
        var sources = new ConcurrentQueue<string?>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (
                instrument.Meter.Name == BufferMetrics.MeterName
                && instrument.Name == "ncode.buffers.secure_pool.rentals"
            )
                meterListener.EnableMeasurementEvents(instrument);
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                if (!inThisFlow.Value)
                    return;

                foreach (var tag in tags)
                {
                    if (tag.Key == "ncode.buffers.rental.source")
                        sources.Enqueue(tag.Value as string);
                }
            }
        );
        listener.Start();

        inThisFlow.Value = true;
        await action(cancellationToken);

        return [.. sources];
    }

    #endregion

    #region Decode Tests

    [Fact]
    public async Task Decode_WhenTheJweIsIntact_ReturnsThePayload()
    {
        var secretKey = CreateRsaKey();
        var token = await EncryptAsync(
            secretKey,
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        Assert.Equal(
            Payload,
            await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None)
        );
    }

    // RFC 7516 allows an empty plaintext: its authentication tag authenticates the empty ciphertext.
    [Fact]
    public async Task Decode_WhenThePlaintextIsEmpty_ReturnsAnEmptyPayload()
    {
        var secretKey = CreateSymmetricKey(256);
        Assert.True(
            Algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.Aes256,
                out var keyManagement
            )
        );
        Assert.True(
            Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                out var contentEncryption
            )
        );
        var credentials = new JoseEncryptionCredentials(
            secretKey,
            keyManagement,
            contentEncryption,
            null
        );
        var token = await JoseSerializer
            .CreateEncoder(new JoseEncryptionParameters(credentials))
            .EncodeAsync(string.Empty, CancellationToken.None);

        var payload = await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None);

        Assert.Equal(string.Empty, payload);
    }

    [Fact]
    public async Task Decode_WhenTheRsaEncryptedKeyIsTampered_FailsLikeATamperedTag()
    {
        var secretKey = CreateRsaKey();
        var token = await EncryptAsync(
            secretKey,
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        await AssertUniformFailureAsync(
            ReplaceSegment(token, 1, FlipFirstBit),
            secretKey,
            CancellationToken.None
        );
        await AssertUniformFailureAsync(
            ReplaceSegment(token, 4, FlipFirstBit),
            secretKey,
            CancellationToken.None
        );
    }

    [Fact]
    public async Task Decode_WhenTheAesWrappedKeyFailsItsIntegrityCheck_FailsLikeATamperedTag()
    {
        var secretKey = CreateSymmetricKey(128);
        var token = await EncryptAsync(
            secretKey,
            AlgorithmNames.KeyManagement.Aes128,
            CancellationToken.None
        );

        await AssertUniformFailureAsync(
            ReplaceSegment(token, 1, FlipFirstBit),
            secretKey,
            CancellationToken.None
        );
        await AssertUniformFailureAsync(
            ReplaceSegment(token, 4, FlipFirstBit),
            secretKey,
            CancellationToken.None
        );
    }

    [Fact]
    public async Task Decode_WhenTheEncryptedKeyHasTheWrongLength_FailsLikeATamperedTag()
    {
        var secretKey = CreateSymmetricKey(128);
        var token = await EncryptAsync(
            secretKey,
            AlgorithmNames.KeyManagement.Aes128,
            CancellationToken.None
        );

        await AssertUniformFailureAsync(
            ReplaceSegment(token, 1, bytes => bytes[..^8]),
            secretKey,
            CancellationToken.None
        );
    }

    [Fact]
    public async Task Decode_WhenTheKeyDoesNotFitTheAlgorithm_ThrowsJoseInvalidAlgorithmException()
    {
        var secretKey = CreateRsaKey();
        var token = await EncryptAsync(
            secretKey,
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        var exception = await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await JoseSerializer.DecodeAsync(token, CreateSymmetricKey(128), CancellationToken.None)
        );

        Assert.Equal(
            "The key is not compatible with the algorithm 'RSA-OAEP-256'.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_UnwrapThrowsIOException_Propagates()
    {
        var decryptor = MockRepository.Create<IRemoteKeyDecryptor>();
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(() => ValueTask.FromException<int>(new IOException("x")))
            .Verifiable();
        var token = await EncryptAsync(
            CreateRsaKey(),
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        await Assert.ThrowsAsync<IOException>(async () =>
            await JoseSerializer.DecodeAsync(
                token,
                CreateRemoteRsaKey(decryptor),
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DecodeAsync_UnwrapThrowsCryptographicException_FailsAtTheTag()
    {
        var decryptor = MockRepository.Create<IRemoteKeyDecryptor>();
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(() => ValueTask.FromException<int>(new CryptographicException("x")))
            .Verifiable();
        var token = await EncryptAsync(
            CreateRsaKey(),
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        var exception = await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(
                token,
                CreateRemoteRsaKey(decryptor),
                CancellationToken.None
            )
        );

        Assert.Equal("Failed to decrypt the JWE.", exception.Message);
    }

    [Fact]
    public async Task DecodeAsync_WhenCompactJweIsDecrypted_RentsPlaintextFromSecurePool()
    {
        var secretKey = CreateSymmetricKey(128);
        var token = await EncryptLargePayloadDirectAsync(
            secretKey,
            JoseSerializationFormat.Compact,
            CancellationToken.None
        );
        var parsedToken = JoseSerializer.Parse(token);
        // The payload writer rents from the shared array pool, so it adds no rental from the secure pool.
        using var payload = new Sequence<byte>(ArrayPool<byte>.Shared);

        var sources = await RecordSecurePoolRentalSourcesAsync(
            cancellationToken =>
                JoseSerializer.DecodeAsync(parsedToken, secretKey, payload, cancellationToken),
            CancellationToken.None
        );

        Assert.Contains("unpooled", sources);
    }

    [Fact]
    public async Task DecodeAsync_WhenJsonJweIsDecrypted_RentsPlaintextFromSecurePool()
    {
        var secretKey = CreateSymmetricKey(128);
        var token = await EncryptLargePayloadDirectAsync(
            secretKey,
            JoseSerializationFormat.Flattened,
            CancellationToken.None
        );
        var parsedToken = JoseSerializer.Parse(token);
        // The payload writer rents from the shared array pool, so it adds no rental from the secure pool.
        using var payload = new Sequence<byte>(ArrayPool<byte>.Shared);

        var sources = await RecordSecurePoolRentalSourcesAsync(
            cancellationToken =>
                JoseSerializer.DecodeAsync(parsedToken, secretKey, payload, cancellationToken),
            CancellationToken.None
        );

        Assert.Contains("unpooled", sources);
    }

    #endregion
}
