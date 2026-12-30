// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jose.Tests;

// See ADR-1575.
public class RemoteKeyJweTests : BaseTests
{
    private const string Payload = """{"foo":"bar","n":123}""";
    private const string RemoteKeyId = "remote-key-1";
    private const string RemoteKid = "remote-kid";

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

    private static RemoteKeyAgreementAlgorithm EcdhEsA256KwRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ECDH-ES+A256KW",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            KeyAgreementAlgorithm = "ECDH",
        };

    private ServiceProvider ServiceProvider { get; }

    private IJoseSerializer JoseSerializer { get; }

    private IAlgorithmCollection AlgorithmCollection { get; }

    private Mock<IRemoteKeyDecryptor> Decryptor { get; }

    private Mock<IRemoteKeyAgreement> Agreement { get; }

    private RSA HeldRsa { get; } = RSA.Create(2048);

    private ECDiffieHellman HeldEcdh { get; } =
        ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    public RemoteKeyJweTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        JoseSerializer = ServiceProvider.GetRequiredService<IJoseSerializer>();
        AlgorithmCollection = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;

        Decryptor = CreateStrictMock<IRemoteKeyDecryptor>();
        Agreement = CreateStrictMock<IRemoteKeyAgreement>();
    }

    protected override async ValueTask DisposeAsyncCore()
    {
        await ServiceProvider.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            HeldRsa.Dispose();
            HeldEcdh.Dispose();
        }

        base.Dispose(disposing);
    }

    #region Helpers

    private KeyManagementAlgorithm GetKeyManagementAlgorithm(string algorithmName)
    {
        Assert.True(
            AlgorithmCollection.TryGetKeyManagementAlgorithm(algorithmName, out var algorithm)
        );
        return algorithm;
    }

    private AuthenticatedEncryptionAlgorithm GetAuthenticatedEncryptionAlgorithm(
        string algorithmName
    )
    {
        Assert.True(
            AlgorithmCollection.TryGetAuthenticatedEncryptionAlgorithm(
                algorithmName,
                out var algorithm
            )
        );
        return algorithm;
    }

    private RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Services = RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [
                    new(typeof(IRemoteKeyDecryptor), Decryptor.Object),
                    new(typeof(IRemoteKeyAgreement), Agreement.Object),
                ]
            ),
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, RemoteKeyId),
            Algorithm = row,
        };

    private static KeyMetadata CreateMetadata() =>
        new() { KeyId = RemoteKid, Use = SecretKeyUses.Encryption };

    private SecretKey CreateRemoteRsaKey() =>
        SecretKeyFactory.CreateRsaRemote(
            CreateMetadata(),
            HeldRsa.ExportSubjectPublicKeyInfo(),
            CreateBinding(RsaOaep256Row)
        );

    private SecretKey CreateRemoteEccKey() =>
        SecretKeyFactory.CreateEccRemote(
            CreateMetadata(),
            HeldEcdh.ExportSubjectPublicKeyInfo(),
            CreateBinding(EcdhEsA256KwRow)
        );

    private JoseEncryptionCredentials CreateCredentials(
        SecretKey secretKey,
        string algorithmName
    ) =>
        new(
            secretKey,
            GetKeyManagementAlgorithm(algorithmName),
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm),
            null
        );

    private ValueTask<string> EncodeCompactAsync(
        SecretKey secretKey,
        string algorithmName,
        CancellationToken cancellationToken
    ) =>
        JoseSerializer
            .CreateEncoder(
                new JoseEncryptionParameters(CreateCredentials(secretKey, algorithmName))
            )
            .EncodeAsync(Payload, cancellationToken);

    private ValueTask<string> EncodeFlattenedJsonAsync(
        SecretKey remoteKey,
        CancellationToken cancellationToken
    )
    {
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients =
            [
                new JoseRecipientParameters(
                    new JoseKeyManagementCredentials(
                        remoteKey,
                        GetKeyManagementAlgorithm(AlgorithmNames.KeyManagement.RsaOaep256)
                    )
                ),
            ],
        };
        return JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, cancellationToken);
    }

    private void SetupDecrypt() =>
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.Is<RemoteDecryptionRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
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

    private void SetupDeriveSharedSecret() =>
        Agreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.Is<RemoteKeyAgreementRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (
                    RemoteKeyAgreementRequest request,
                    Memory<byte> sharedSecret,
                    CancellationToken cancellationToken
                ) =>
                {
                    using var peer = ECDiffieHellman.Create();
                    peer.ImportSubjectPublicKeyInfo(request.PeerSubjectPublicKeyInfo.Span, out _);
                    using var peerPublicKey = peer.PublicKey;
                    var secret = HeldEcdh.DeriveRawSecretAgreement(peerPublicKey);
                    secret.CopyTo(sharedSecret);
                    return ValueTask.FromResult(secret.Length);
                }
            )
            .Verifiable(Times.Once());

    #endregion

    #region DecodeAsync Tests

    [Fact]
    public async Task DecodeAsync_RsaOaep256ToARemoteKey_DecryptsThroughTheService()
    {
        SetupDecrypt();
        var remoteKey = CreateRemoteRsaKey();
        var token = await EncodeCompactAsync(
            remoteKey,
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        var decoded = await JoseSerializer.DecodeAsync(token, remoteKey, CancellationToken.None);

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task DecodeAsync_EcdhEsA256KwToARemoteKey_AgreesThroughTheService()
    {
        SetupDeriveSharedSecret();
        var remoteKey = CreateRemoteEccKey();
        var token = await EncodeCompactAsync(
            remoteKey,
            AlgorithmNames.KeyManagement.EcdhEsAes256,
            CancellationToken.None
        );

        var decoded = await JoseSerializer.DecodeAsync(token, remoteKey, CancellationToken.None);

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task DecodeAsync_ServiceRefusesTheCiphertext_FailsAtTheTag()
    {
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(() => ValueTask.FromException<int>(new CryptographicException("refused")))
            .Verifiable();
        var remoteKey = CreateRemoteRsaKey();
        var token = await EncodeCompactAsync(
            remoteKey,
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );

        await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(token, remoteKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task DecodeAsync_JsonSerializationToARemoteKey_DecryptsThroughTheService()
    {
        SetupDecrypt();
        var remoteKey = CreateRemoteRsaKey();
        var token = await EncodeFlattenedJsonAsync(remoteKey, CancellationToken.None);

        var decoded = await JoseSerializer.DecodeAsync(token, remoteKey, CancellationToken.None);

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task DecodeAsync_RsaOaep256EncryptedKeyNotTheModulusSize_FailsAtTheTagWithoutCallingTheService()
    {
        var remoteKey = CreateRemoteRsaKey();
        var token = await EncodeCompactAsync(
            remoteKey,
            AlgorithmNames.KeyManagement.RsaOaep256,
            CancellationToken.None
        );
        var segments = token.Split('.');
        segments[1] = BinaryTextEncoding.EncodeToString(
            new byte[255],
            BinaryTextFormat.Base64UrlStrict
        );
        var tampered = string.Join('.', segments);

        await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(tampered, remoteKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task DecodeAsync_JsonSerializationAndTheServiceFails_ThrowsTheServiceFailure()
    {
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(() => ValueTask.FromException<int>(new IOException("unreachable")))
            .Verifiable(Times.Once());
        var remoteKey = CreateRemoteRsaKey();
        var token = await EncodeFlattenedJsonAsync(remoteKey, CancellationToken.None);

        await Assert.ThrowsAsync<IOException>(async () =>
            await JoseSerializer.DecodeAsync(token, remoteKey, CancellationToken.None)
        );
    }

    #endregion
}
