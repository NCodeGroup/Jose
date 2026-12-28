// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

// See ADR-1733.
public class CoseRemoteKeyTests
{
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    private static CoseDecryptionParameters DecryptionParameters(SecretKey key) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.RsaesOaepSha256],
            Keys = [key],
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

    [Fact]
    public async Task DecryptAsync_RsaOaepRecipientWithARemoteKey_DecryptsThroughTheService()
    {
        await using var host = new CoseTestHost();
        using var remote = new CoseRemoteRsaKey(host.KeyFactory);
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
        remote.Provider.Verify();
    }

    [Fact]
    public async Task DecryptAsync_WriterOverload_WritesThePlaintext()
    {
        await using var host = new CoseTestHost();
        using var remote = new CoseRemoteRsaKey(host.KeyFactory);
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
        remote.Provider.Verify();
    }

    [Fact]
    public async Task DecryptAsync_RecipientKeyThatDoesNotFit_ReportsDecryptionFailed()
    {
        await using var host = new CoseTestHost();
        using var remote = new CoseRemoteRsaKey(host.KeyFactory);
        var other = host.KeyFactory.CreateRsa(
            new KeyMetadata { KeyId = "remote-rsa" },
            RSA.Create(2048)
        );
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
        using var remote = new CoseRemoteRsaKey(host.KeyFactory);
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
    public async Task DecryptAsync_Canceled_Throws()
    {
        await using var host = new CoseTestHost();
        using var remote = new CoseRemoteRsaKey(host.KeyFactory);
        var encoded = EncodeEncrypt(host, remote.Key);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await host.Serializer.DecryptAsync(
                encoded,
                DecryptionParameters(remote.Key),
                new CancellationToken(canceled: true)
            )
        );
    }
}
