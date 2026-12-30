// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Moq;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Messages;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Cose.Tests.Messages;

// See ADR-1733 and ADR-1739.
public class CoseRemoteKeyTests : IDisposable
{
    private const string RemoteKeyId = "remote-key-1";

    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Gets the repository of the strict mocks, which each test verifies when it is disposed.
    /// </summary>
    private MockRepository Mocks { get; } = new(MockBehavior.Strict);

    /// <inheritdoc />
    public void Dispose()
    {
        Mocks.Verify();
    }

    /// <summary>
    /// An RSA key held in a fake key management service: a strict mock of its decryptor decrypts with an RSA key the
    /// service holds, so a test sees each call the library makes to the service.
    /// </summary>
    private sealed class RemoteRsaKey : IDisposable
    {
        private static RemoteDecryptionAlgorithm RsaOaep256Row { get; } =
            new()
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "RSA-OAEP-256",
                SecretType = "rsa",
                KeySizeBits = 2048,
                KeySpec = "RSA_2048",
                EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
            };

        /// <summary>
        /// Initializes a new instance of the <see cref="RemoteRsaKey"/> class.
        /// </summary>
        /// <param name="mocks">The repository that creates the decryptor mock.</param>
        /// <param name="keyFactory">The factory that creates the key.</param>
        public RemoteRsaKey(MockRepository mocks, ISecretKeyFactory keyFactory)
        {
            Decryptor = mocks.Create<IRemoteKeyDecryptor>();
            var binding = new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [new(typeof(IRemoteKeyDecryptor), Decryptor.Object)]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, RemoteKeyId),
                Algorithm = RsaOaep256Row,
            };
            Key = keyFactory.CreateRsaRemote(
                new KeyMetadata { KeyId = "remote-rsa", Use = SecretKeyUses.Encryption },
                HeldRsa.ExportSubjectPublicKeyInfo(),
                binding
            );
        }

        /// <summary>
        /// Gets the RSA key that the fake service holds.
        /// </summary>
        public RSA HeldRsa { get; } = RSA.Create(2048);

        /// <summary>
        /// Gets the strict mock of the service's decryptor.
        /// </summary>
        public Mock<IRemoteKeyDecryptor> Decryptor { get; }

        /// <summary>
        /// Gets the key that the service holds.
        /// </summary>
        public SecretKey Key { get; }

        /// <summary>
        /// Expects one decryption, which the service answers with the RSA key it holds.
        /// </summary>
        public void SetupDecrypt() =>
            Decryptor
                .Setup(x =>
                    x.DecryptAsync(
                        It.Is<RemoteDecryptionRequest>(r => r.KeyId == RemoteKeyId),
                        It.IsAny<Memory<byte>>(),
                        It.IsAny<CancellationToken>()
                    )
                )
                .Returns(
                    (
                        RemoteDecryptionRequest request,
                        Memory<byte> plaintext,
                        CancellationToken _
                    ) =>
                    {
                        var bytes = HeldRsa.Decrypt(
                            request.Ciphertext.ToArray(),
                            RSAEncryptionPadding.OaepSHA256
                        );
                        bytes.CopyTo(plaintext);
                        return ValueTask.FromResult(bytes.Length);
                    }
                )
                .Verifiable(Times.Once());

        /// <summary>
        /// Expects one decryption, which the service fails with the exception.
        /// </summary>
        /// <param name="exception">The exception the service throws.</param>
        public void SetupDecryptFailure(Exception exception) =>
            Decryptor
                .Setup(x =>
                    x.DecryptAsync(
                        It.IsAny<RemoteDecryptionRequest>(),
                        It.IsAny<Memory<byte>>(),
                        It.IsAny<CancellationToken>()
                    )
                )
                .ThrowsAsync(exception)
                .Verifiable(Times.Once());

        /// <summary>
        /// Expects one decryption, which the service answers with the given number of bytes.
        /// </summary>
        /// <param name="length">The length of the plaintext the service reports.</param>
        public void SetupDecryptLength(int length) =>
            Decryptor
                .Setup(x =>
                    x.DecryptAsync(
                        It.IsAny<RemoteDecryptionRequest>(),
                        It.IsAny<Memory<byte>>(),
                        It.IsAny<CancellationToken>()
                    )
                )
                .ReturnsAsync(length)
                .Verifiable(Times.Once());

        /// <inheritdoc />
        public void Dispose() => HeldRsa.Dispose();
    }

    private static CoseDecryptionParameters DecryptionParameters(params SecretKey[] keys) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.RsaesOaepSha256],
            Keys = keys,
        };

    private static byte[] EncodeEncrypt(CoseTestHost host, SecretKey key) =>
        host.Serializer.EncodeEncrypt(
            Content,
            new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.RsaesOaepSha256))]
            ),
            new CoseEncodingParameters()
        );

    private static CoseVerificationParameters VerificationParameters(params SecretKey[] keys) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.RsaesOaepSha256],
            Keys = keys,
        };

    private static byte[] EncodeMac(CoseTestHost host, SecretKey key) =>
        host.Serializer.EncodeMac(
            Content,
            new CoseRecipients(
                CoseAlgorithms.HmacSha256,
                [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.RsaesOaepSha256))]
            ),
            new CoseEncodingParameters()
        );

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_RsaOaepRecipientWithARemoteKey_DecryptsThroughTheService()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecrypt();
        var encoded = EncodeEncrypt(host, remote.Key);

        var decrypted = await host.Serializer.DecryptAsync(
            encoded,
            DecryptionParameters(remote.Key),
            CancellationToken.None
        );

        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Same(remote.Key, decrypted.Key);
        Assert.NotNull(decrypted.Recipient);
    }

    [Fact]
    public async Task DecryptAsync_WriterOverload_WritesThePlaintext()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecrypt();
        var encoded = EncodeEncrypt(host, remote.Key);
        using var plaintext = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);

        var decrypted = await host.Serializer.DecryptAsync(
            encoded,
            DecryptionParameters(remote.Key),
            plaintext,
            CancellationToken.None
        );

        Assert.Equal(Content, plaintext.WrittenSpan.ToArray());
        Assert.Equal(CoseMessageType.Encrypt, decrypted.MessageType);
    }

    [Fact]
    public async Task DecryptAsync_RecipientKeyThatDoesNotFit_ReportsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        using var otherRsa = RSA.Create(2048);
        var other = host.KeyFactory.CreateRsa(new KeyMetadata { KeyId = "remote-rsa" }, otherRsa);
        var encoded = EncodeEncrypt(host, remote.Key);

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(other),
                CancellationToken.None
            )
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Fact]
    public async Task DecryptAsync_ServiceFails_Propagates()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptFailure(new IOException("The service is unreachable."));
        var encoded = EncodeEncrypt(host, remote.Key);

        await Assert.ThrowsAsync<IOException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(remote.Key),
                CancellationToken.None
            )
        );
    }

    [Fact]
    // See ADR-1744.
    public async Task DecryptAsync_ServiceThrowsInvalidOperationException_Propagates()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptFailure(new InvalidOperationException("The service is in a bad state."));
        var encoded = EncodeEncrypt(host, remote.Key);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(remote.Key),
                CancellationToken.None
            )
        );
    }

    [Fact]
    // See ADR-1744.
    public async Task VerifyAsync_ServiceThrowsInvalidOperationException_Propagates()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptFailure(new InvalidOperationException("The service is in a bad state."));
        var encoded = EncodeMac(host, remote.Key);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await host.Serializer.VerifyAsync(
                encoded,
                VerificationParameters(remote.Key),
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DecryptAsync_Canceled_Throws()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        var encoded = EncodeEncrypt(host, remote.Key);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(remote.Key),
                new CancellationToken(canceled: true)
            )
        );
    }

    [Fact]
    public async Task DecryptAsync_ServiceThrowsCryptographicException_ReportsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptFailure(
            new CryptographicException("The service refused the ciphertext.")
        );
        var encoded = EncodeEncrypt(host, remote.Key);

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(remote.Key),
                CancellationToken.None
            )
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Fact]
    public async Task DecryptAsync_ServiceReturnsAWrongLengthKey_ReportsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptLength(8);
        var encoded = EncodeEncrypt(host, remote.Key);

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(remote.Key),
                CancellationToken.None
            )
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Fact]
    public async Task DecryptAsync_FirstKeyFailsAndSecondKeyDecrypts_UsesTheSecondKey()
    {
        await using var host = new CoseTestHost();
        using var failing = new RemoteRsaKey(Mocks, host.KeyFactory);
        using var working = new RemoteRsaKey(Mocks, host.KeyFactory);
        failing.SetupDecryptFailure(
            new CryptographicException("The service refused the ciphertext.")
        );
        working.SetupDecrypt();
        var encoded = EncodeEncrypt(host, working.Key);

        var decrypted = await host.Serializer.DecryptAsync(
            encoded,
            DecryptionParameters(failing.Key, working.Key),
            CancellationToken.None
        );

        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Same(working.Key, decrypted.Key);
    }

    #endregion

    #region Verify Tests

    [Fact]
    public async Task Verify_RsaOaepRecipientWithARemoteKey_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        var encoded = EncodeMac(host, remote.Key);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(encoded, VerificationParameters(remote.Key))
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    #endregion

    #region VerifyAsync Tests

    [Fact]
    public async Task VerifyAsync_RsaOaepRecipientWithARemoteKey_VerifiesThroughTheService()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecrypt();
        var encoded = EncodeMac(host, remote.Key);

        var verified = await host.Serializer.VerifyAsync(
            encoded,
            VerificationParameters(remote.Key),
            CancellationToken.None
        );

        Assert.Equal(CoseMessageType.Mac, verified.MessageType);
        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Same(remote.Key, verified.Key);
        Assert.NotNull(verified.Recipient);
    }

    [Fact]
    public async Task VerifyAsync_ServiceFails_Propagates()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptFailure(new IOException("The service is unreachable."));
        var encoded = EncodeMac(host, remote.Key);

        await Assert.ThrowsAsync<IOException>(async () =>
            await host.Serializer.VerifyAsync(
                encoded,
                VerificationParameters(remote.Key),
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task VerifyAsync_ServiceThrowsCryptographicException_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecryptFailure(
            new CryptographicException("The service refused the ciphertext.")
        );
        var encoded = EncodeMac(host, remote.Key);

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.VerifyAsync(
                encoded,
                VerificationParameters(remote.Key),
                CancellationToken.None
            )
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_FirstKeyFailsAndSecondKeyVerifies_UsesTheSecondKey()
    {
        await using var host = new CoseTestHost();
        using var failing = new RemoteRsaKey(Mocks, host.KeyFactory);
        using var working = new RemoteRsaKey(Mocks, host.KeyFactory);
        failing.SetupDecryptFailure(
            new CryptographicException("The service refused the ciphertext.")
        );
        working.SetupDecrypt();
        var encoded = EncodeMac(host, working.Key);

        var verified = await host.Serializer.VerifyAsync(
            encoded,
            VerificationParameters(failing.Key, working.Key),
            CancellationToken.None
        );

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Same(working.Key, verified.Key);
    }

    [Fact]
    public async Task VerifyAsync_Canceled_Throws()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        var encoded = EncodeMac(host, remote.Key);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await host.Serializer.VerifyAsync(
                encoded,
                VerificationParameters(remote.Key),
                new CancellationToken(canceled: true)
            )
        );
    }

    [Fact]
    public async Task VerifyAsync_ServiceReturnsAKeyTheMacAlgorithmRejects_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        using var remote = new RemoteRsaKey(Mocks, host.KeyFactory);
        remote.SetupDecrypt();
        var shortMacKey = CoseTestKeys.Hex(CoseTestKeys.AesKey);
        var protectedHeaders = CborMapWriter.EncodeProtected(
            new Dictionary<CoseLabel, CoseValue> { [1] = CoseValue.FromInt64(5) }
        );
        var structure = CoseStructures.Mac("MAC", protectedHeaders, [], Content);
        using var hmac = new HMACSHA256(shortMacKey);
        var encoded = CoseMessageWriter.Mac(
            CoseTags.Mac,
            protectedHeaders,
            new Dictionary<CoseLabel, CoseValue>(),
            Content,
            hmac.ComputeHash(structure),
            [
                new CoseLayerEntry(
                    [],
                    new Dictionary<CoseLabel, CoseValue>
                    {
                        [1] = CoseValue.FromInt64(CoseAlgorithmIdentifiers.RsaesOaepSha256),
                        [4] = CoseValue.FromByteString("remote-rsa"u8),
                    },
                    remote.HeldRsa.Encrypt(shortMacKey, RSAEncryptionPadding.OaepSHA256)
                ),
            ]
        );

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.VerifyAsync(
                encoded,
                VerificationParameters(remote.Key),
                CancellationToken.None
            )
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_Mac0_VerifiesWithTheSynchronousCode()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey, "our-secret");
        var encoded = host.Serializer.EncodeMac0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.HmacSha256),
            new CoseEncodingParameters()
        );
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            Keys = [key],
        };

        var verified = await host.Serializer.VerifyAsync(
            encoded,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(CoseMessageType.Mac0, verified.MessageType);
        Assert.Equal(Content, verified.Content.ToArray());
    }

    #endregion
}
