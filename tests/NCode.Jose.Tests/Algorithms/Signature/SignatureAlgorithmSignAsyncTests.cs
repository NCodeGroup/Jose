// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms.Signature;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jose.Tests.Algorithms.Signature;

// See ADR-1565.
public class SignatureAlgorithmSignAsyncTests : BaseTests
{
    private const string KeyId = "key-1";

    private static byte[] SigningInput { get; } = "signing input"u8.ToArray();

    private static RemoteSigningAlgorithm Ps256Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private static RemoteSigningAlgorithm Rs256Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PKCS1_V1_5_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private static RemoteSigningAlgorithm Es256Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ES256",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
            IsDerEncodedSignature = true,
        };

    private static RemoteSigningAlgorithm MlDsa65Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-DSA-65",
            SecretType = SecretKeyTypes.Akp,
            KeySizeBits = MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes * 8,
            Curve = "ML-DSA-65",
            KeySpec = "ML_DSA_65",
            SigningAlgorithm = "ML_DSA_SHAKE_256",
            IsExternalMu = true,
        };

    private Mock<IRemoteKeySigner> Signer { get; }

    private RSA HeldRsa { get; } = RSA.Create(2048);

    private RSA OtherRsa { get; } = RSA.Create(2048);

    private ECDsa HeldEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private ECDsa OtherEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public SignatureAlgorithmSignAsyncTests()
    {
        Signer = CreateStrictMock<IRemoteKeySigner>();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            HeldRsa.Dispose();
            OtherRsa.Dispose();
            HeldEcdsa.Dispose();
            OtherEcdsa.Dispose();
        }

        base.Dispose(disposing);
    }

    private RemoteKeyBinding CreateBinding(RemoteSigningAlgorithm row) =>
        new()
        {
            Services = RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [new(typeof(IRemoteKeySigner), Signer.Object)]
            ),
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, KeyId),
            Algorithm = row,
        };

    private RsaSecretKey CreateRemoteRsaKey(RemoteSigningAlgorithm row) =>
        SecretKeyFactory.CreateRsaRemote(
            new KeyMetadata { KeyId = "kid" },
            HeldRsa.ExportSubjectPublicKeyInfo(),
            CreateBinding(row)
        );

    private EccSecretKey CreateRemoteEccKey() =>
        SecretKeyFactory.CreateEccRemote(
            new KeyMetadata { KeyId = "kid" },
            HeldEcdsa.ExportSubjectPublicKeyInfo(),
            CreateBinding(Es256Row)
        );

    private static RsaSignatureAlgorithm CreatePs256Algorithm() =>
        new("PS256", HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    private static RsaSignatureAlgorithm CreateRs256Algorithm() =>
        new("RS256", HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    private static EccSignatureAlgorithm CreateEs256Algorithm() =>
        EccSignatureAlgorithmFactory.Create(
            "ES256",
            ECCurve.NamedCurves.nistP256,
            HashAlgorithmName.SHA256
        );

    // ML-DSA's SubjectPublicKeyInfo export is [Experimental] (SYSLIB5006), but FIPS 204 and RFC 9881 fix it.
#pragma warning disable SYSLIB5006
    private AkpSecretKey CreateRemoteMlDsaKey(MLDsa held) =>
        SecretKeyFactory.CreateAkpRemote(
            new KeyMetadata { KeyId = "kid" },
            held.ExportSubjectPublicKeyInfo(),
            CreateBinding(MlDsa65Row)
        );
#pragma warning restore SYSLIB5006

    private static MlDsaSignatureAlgorithm CreateMlDsa65Algorithm() =>
        new("ML-DSA-65", MLDsaAlgorithm.MLDsa65, HashAlgorithmName.SHA384);

    // The row has the service sign the 64-byte message representative μ, and that signature is the one pure ML-DSA
    // makes over the message, so a stand-in for the service signs the message itself.
    private void SetupProviderSignsMessage(MLDsa signer) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == KeyId && r.Data.Length == 64),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    var bytes = signer.SignData(SigningInput);
                    bytes.CopyTo(destination);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable();

    private void SetupProviderReturns(byte[] providerSignature) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == KeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSignature.CopyTo(destination);
                    return ValueTask.FromResult(providerSignature.Length);
                }
            )
            .Verifiable();

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_WhenRemoteRsaKeyAndPs256_ReturnsSignatureThatVerifies()
    {
        var digest = SHA256.HashData(SigningInput);
        SetupProviderReturns(
            HeldRsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
        );
        var algorithm = CreatePs256Algorithm();
        var secretKey = CreateRemoteRsaKey(Ps256Row);
        var signature = new byte[256];

        var written = await algorithm.SignAsync(
            secretKey,
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(256, written);
        Assert.True(
            HeldRsa.VerifyData(
                SigningInput,
                signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenRemoteRsaKeyAndRs256_ReturnsSignatureThatVerifies()
    {
        var digest = SHA256.HashData(SigningInput);
        SetupProviderReturns(
            HeldRsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
        );
        var algorithm = CreateRs256Algorithm();
        var secretKey = CreateRemoteRsaKey(Rs256Row);
        var signature = new byte[256];

        var written = await algorithm.SignAsync(
            secretKey,
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(256, written);
        Assert.True(
            HeldRsa.VerifyData(
                SigningInput,
                signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenRemoteEccKeyAndEs256_ReturnsSignatureThatVerifies()
    {
        var digest = SHA256.HashData(SigningInput);
        SetupProviderReturns(HeldEcdsa.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence));
        var algorithm = CreateEs256Algorithm();
        var secretKey = CreateRemoteEccKey();
        var signature = new byte[64];

        var written = await algorithm.SignAsync(
            secretKey,
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(64, written);
        Assert.True(
            HeldEcdsa.VerifyData(
                SigningInput,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenRemoteRsaProviderReturnsAnotherKeysSignature_ThrowsJoseException()
    {
        var digest = SHA256.HashData(SigningInput);
        SetupProviderReturns(
            OtherRsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
        );
        var algorithm = CreatePs256Algorithm();
        var secretKey = CreateRemoteRsaKey(Ps256Row);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await algorithm.SignAsync(
                secretKey,
                SigningInput,
                new byte[256],
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The remote key '{KeyId}' returned a signature that its public key does not verify.",
            exception.Message
        );
    }

    [Fact]
    public async Task SignAsync_WhenRemoteEccProviderReturnsAnotherKeysSignature_ThrowsJoseException()
    {
        var digest = SHA256.HashData(SigningInput);
        SetupProviderReturns(OtherEcdsa.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence));
        var algorithm = CreateEs256Algorithm();
        var secretKey = CreateRemoteEccKey();

        await Assert.ThrowsAsync<JoseException>(async () =>
            await algorithm.SignAsync(secretKey, SigningInput, new byte[64], CancellationToken.None)
        );
    }

    [MlDsaFact]
    public async Task SignAsync_WhenRemoteMlDsaKey_ReturnsSignatureThatVerifies()
    {
        using var held = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        SetupProviderSignsMessage(held);
        var algorithm = CreateMlDsa65Algorithm();
        var secretKey = CreateRemoteMlDsaKey(held);
        var signature = new byte[MLDsaAlgorithm.MLDsa65.SignatureSizeInBytes];

        var written = await algorithm.SignAsync(
            secretKey,
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(signature.Length, written);
        Assert.True(held.VerifyData(SigningInput, signature));
    }

    [MlDsaFact]
    public async Task SignAsync_WhenRemoteMlDsaProviderReturnsAnotherKeysSignature_ThrowsJoseException()
    {
        using var held = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using var other = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        SetupProviderSignsMessage(other);
        var algorithm = CreateMlDsa65Algorithm();
        var secretKey = CreateRemoteMlDsaKey(held);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await algorithm.SignAsync(
                secretKey,
                SigningInput,
                new byte[MLDsaAlgorithm.MLDsa65.SignatureSizeInBytes],
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The remote key '{KeyId}' returned a signature that its public key does not verify.",
            exception.Message
        );
    }

    [Fact]
    public async Task SignAsync_WhenRemoteProviderReturnsAShortSignature_ThrowsJoseException()
    {
        var digest = SHA256.HashData(SigningInput);
        var fullSignature = HeldRsa.SignHash(
            digest,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss
        );
        SetupProviderReturns(fullSignature[..128]);
        var algorithm = CreatePs256Algorithm();
        var secretKey = CreateRemoteRsaKey(Ps256Row);

        await Assert.ThrowsAsync<JoseException>(async () =>
            await algorithm.SignAsync(
                secretKey,
                SigningInput,
                new byte[256],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenRemoteKeyIsIncompatible_ThrowsBeforeCallingTheProvider()
    {
        var algorithm = CreateRs256Algorithm();
        var secretKey = CreateRemoteEccKey();

        await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await algorithm.SignAsync(
                secretKey,
                SigningInput,
                new byte[256],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenLocalKey_CompletesSynchronouslyWithAVerifiableSignature()
    {
        using var rsa = RSA.Create(2048);
        var secretKey = SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "local" }, rsa);
        var algorithm = CreatePs256Algorithm();
        var signature = new byte[256];

        var task = algorithm.SignAsync(secretKey, SigningInput, signature, CancellationToken.None);

        Assert.True(task.IsCompletedSuccessfully);
        Assert.Equal(256, await task);
        Assert.True(algorithm.Verify(secretKey, SigningInput, signature));
    }

    [Fact]
    public async Task SignAsync_WhenLocalKeyAndSignatureBufferIsTooSmall_ThrowsJoseException()
    {
        using var rsa = RSA.Create(2048);
        var secretKey = SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "local" }, rsa);
        var algorithm = CreatePs256Algorithm();

        await Assert.ThrowsAsync<JoseException>(async () =>
            await algorithm.SignAsync(secretKey, SigningInput, new byte[16], CancellationToken.None)
        );
    }

    #endregion
}
