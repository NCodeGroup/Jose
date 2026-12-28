// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Moq;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Cose.Tests;

/// <summary>
/// An RSA key held in a fake key management service: a strict mock of the provider decrypts with an RSA key the
/// service holds, so a test sees each call the library makes to the service.
/// </summary>
// See ADR-1733.
internal sealed class CoseRemoteRsaKey : IDisposable
{
    public const string RemoteKeyId = "remote-key-1";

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

    public CoseRemoteRsaKey(ISecretKeyFactory keyFactory)
    {
        var binding = new RemoteKeyBinding
        {
            Provider = Provider.Object,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, RemoteKeyId),
            Algorithm = RsaOaep256Row,
        };
        Key = keyFactory.CreateRsaRemote(
            new KeyMetadata { KeyId = "remote-rsa", Use = SecretKeyUses.Encryption },
            HeldRsa.ExportSubjectPublicKeyInfo(),
            binding
        );
    }

    public RSA HeldRsa { get; } = RSA.Create(2048);

    public Mock<IRemoteKeyProvider> Provider { get; } = new(MockBehavior.Strict);

    public SecretKey Key { get; }

    public void SetupDecrypt() =>
        Provider
            .Setup(x =>
                x.DecryptAsync(
                    It.Is<RemoteDecryptionRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (RemoteDecryptionRequest request, Memory<byte> plaintext, CancellationToken _) =>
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

    public void SetupDecryptFailure(Exception exception) =>
        Provider
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(exception);

    public void Dispose() => HeldRsa.Dispose();
}
