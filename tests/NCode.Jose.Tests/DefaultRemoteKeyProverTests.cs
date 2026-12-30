// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jose.Tests;

// See ADR-1578 decision 3.
public class DefaultRemoteKeyProverTests : BaseTests
{
    private const string RemoteKeyId = "remote-key-1";
    private const string RemoteKid = "remote-kid";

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

    private static RemoteKeyEncapsulationAlgorithm MlKem768Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-KEM-768",
            SecretType = SecretKeyTypes.MlKem,
            KeySizeBits = MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes * 8,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    private static RemoteSigningAlgorithm SlhDsaSha2128sRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "SLH-DSA-SHA2-128s",
            SecretType = SecretKeyTypes.SlhDsa,
            KeySizeBits = 256,
            Curve = "SLH-DSA-SHA2-128s",
            KeySpec = "PQ_SIGN_SLH_DSA_SHA2_128S",
            SigningAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S",
        };

    private static RemoteSigningAlgorithm UnregisteredRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "XX999",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
            IsDerEncodedSignature = true,
        };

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

    private ServiceProvider ServiceProvider { get; }

    private IRemoteKeyProver Prover { get; }

    private Mock<IRemoteKeySigner> Signer { get; }

    private Mock<IRemoteKeyDecryptor> Decryptor { get; }

    private Mock<IRemoteKeyDecapsulator> Decapsulator { get; }

    private ECDsa HeldEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private ECDsa OtherEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private RSA HeldRsa { get; } = RSA.Create(2048);

    private RSA OtherRsa { get; } = RSA.Create(2048);

    public DefaultRemoteKeyProverTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        Prover = ServiceProvider.GetRequiredService<IRemoteKeyProver>();

        Signer = CreateStrictMock<IRemoteKeySigner>();
        Decryptor = CreateStrictMock<IRemoteKeyDecryptor>();
        Decapsulator = CreateStrictMock<IRemoteKeyDecapsulator>();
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
            HeldEcdsa.Dispose();
            OtherEcdsa.Dispose();
            HeldRsa.Dispose();
            OtherRsa.Dispose();
        }

        base.Dispose(disposing);
    }

    #region Helpers

    private RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Services = RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [
                    new(typeof(IRemoteKeySigner), Signer.Object),
                    new(typeof(IRemoteKeyDecryptor), Decryptor.Object),
                    new(typeof(IRemoteKeyDecapsulator), Decapsulator.Object),
                ]
            ),
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, RemoteKeyId),
            Algorithm = row,
        };

    private static KeyMetadata CreateMetadata() => new() { KeyId = RemoteKid };

    private SecretKey CreateRemoteEccKey(RemoteSigningAlgorithm row) =>
        SecretKeyFactory.CreateEccRemote(
            CreateMetadata(),
            HeldEcdsa.ExportSubjectPublicKeyInfo(),
            CreateBinding(row)
        );

    private SecretKey CreateRemoteRsaKey() =>
        SecretKeyFactory.CreateRsaRemote(
            CreateMetadata(),
            HeldRsa.ExportSubjectPublicKeyInfo(),
            CreateBinding(RsaOaep256Row)
        );

    private SecretKey CreateRemoteMlDsaKey(byte[] subjectPublicKeyInfo) =>
        SecretKeyFactory.CreateAkpRemote(
            CreateMetadata(),
            subjectPublicKeyInfo,
            CreateBinding(MlDsa65Row)
        );

    private SecretKey CreateRemoteMlKemKey(byte[] subjectPublicKeyInfo) =>
        SecretKeyFactory.CreateMlKemRemote(
            CreateMetadata(),
            subjectPublicKeyInfo,
            CreateBinding(MlKem768Row)
        );

    private SecretKey CreateRemoteSlhDsaKey(byte[] subjectPublicKeyInfo) =>
        SecretKeyFactory.CreateSlhDsaRemote(
            CreateMetadata(),
            subjectPublicKeyInfo,
            CreateBinding(SlhDsaSha2128sRow)
        );

    // A SubjectPublicKeyInfo that names a post-quantum algorithm and holds a public key of zeros, for a key a
    // platform that lacks the algorithm can only read.
    private static byte[] CreateSubjectPublicKeyInfo(string algorithmOid, int publicKeySizeBytes)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(algorithmOid);
            }

            writer.WriteBitString(new byte[publicKeySizeBytes]);
        }

        return writer.Encode();
    }

    // ML-DSA's, ML-KEM's and SLH-DSA's SubjectPublicKeyInfo export and ML-DSA's external-μ signing are [Experimental]
    // (SYSLIB5006), but FIPS 203 to FIPS 205 and RFC 9881, RFC 9909 and RFC 9935 fix them.
#pragma warning disable SYSLIB5006
    private static byte[] ExportMlDsaPublicKey(MLDsa key) => key.ExportSubjectPublicKeyInfo();

    private static byte[] ExportMlKemPublicKey(MLKem key) => key.ExportSubjectPublicKeyInfo();

    private static byte[] ExportSlhDsaPublicKey(SlhDsa key) => key.ExportSubjectPublicKeyInfo();

    private void SetupSignSlhDsa(SlhDsa signer) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest request, Memory<byte> destination, CancellationToken _) =>
                {
                    var bytes = signer.SignData(request.Data.ToArray());
                    bytes.CopyTo(destination);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable(Times.Once());

    // A service that signs the challenge correctly but reports one byte fewer than it wrote, so only the length of the
    // signature refuses it.
    private void SetupSignSlhDsaReportingOneByteLess(SlhDsa signer) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest request, Memory<byte> destination, CancellationToken _) =>
                {
                    var bytes = signer.SignData(request.Data.ToArray());
                    bytes.CopyTo(destination);
                    return ValueTask.FromResult(bytes.Length - 1);
                }
            )
            .Verifiable(Times.Once());

    // The row has the service sign the message representative μ, so the request carries μ.
    private void SetupSignMessageRepresentative(MLDsa signer) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest request, Memory<byte> destination, CancellationToken _) =>
                {
                    var bytes = signer.SignMu(request.Data.Span);
                    bytes.CopyTo(destination);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable(Times.Once());
#pragma warning restore SYSLIB5006

    private void SetupSignReturns(byte[] signature) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    signature.CopyTo(destination);
                    return ValueTask.FromResult(signature.Length);
                }
            )
            .Verifiable(Times.Once());

    private void SetupSignFails(Exception exception) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(() => ValueTask.FromException<int>(exception))
            .Verifiable(Times.Once());

    private void SetupSign(ECDsa signer) =>
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest request, Memory<byte> destination, CancellationToken _) =>
                {
                    var bytes = signer.SignHash(
                        request.Data.Span,
                        DSASignatureFormat.Rfc3279DerSequence
                    );
                    bytes.CopyTo(destination);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable(Times.Once());

    private void SetupDecapsulate(MLKem decapsulator) =>
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<RemoteDecapsulationRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (
                    RemoteDecapsulationRequest request,
                    Memory<byte> sharedSecret,
                    CancellationToken _
                ) =>
                {
                    var bytes = decapsulator.Decapsulate(request.Ciphertext.ToArray());
                    bytes.CopyTo(sharedSecret);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable(Times.Once());

    private void SetupDecapsulateReturns(Func<ValueTask<int>> result) =>
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<RemoteDecapsulationRequest>(r => r.KeyId == RemoteKeyId),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(result)
            .Verifiable(Times.Once());

    private void SetupDecrypt(RSA decrypter) =>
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
                    var bytes = decrypter.Decrypt(
                        request.Ciphertext.ToArray(),
                        RSAEncryptionPadding.OaepSHA256
                    );
                    bytes.CopyTo(plaintext);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable(Times.Once());

    #endregion

    #region ProveAsync Tests

    [Fact]
    public async Task ProveAsync_WhenTheServiceSignsWithTheKey_Completes()
    {
        SetupSign(HeldEcdsa);
        var remoteKey = CreateRemoteEccKey(Es256Row);

        await Prover.ProveAsync(remoteKey, CancellationToken.None);
    }

    [Fact]
    public async Task ProveAsync_WhenTheServiceSignsWithAnotherKey_ThrowsRefused()
    {
        SetupSign(OtherEcdsa);
        var remoteKey = CreateRemoteEccKey(Es256Row);

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not sign with the private half", exception.Message);
    }

    [PlatformFact("ML-DSA-MU")]
    public async Task ProveAsync_WhenTheServiceSignsMlDsaWithTheKey_Completes()
    {
        using var held = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        SetupSignMessageRepresentative(held);
        var remoteKey = CreateRemoteMlDsaKey(ExportMlDsaPublicKey(held));

        await Prover.ProveAsync(remoteKey, CancellationToken.None);
    }

    [MlDsaFact]
    public async Task ProveAsync_WhenTheServiceReturnsAnMlDsaSignatureThatDoesNotVerify_ThrowsRefused()
    {
        using var held = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        SetupSignReturns(new byte[MLDsaAlgorithm.MLDsa65.SignatureSizeInBytes]);
        var remoteKey = CreateRemoteMlDsaKey(ExportMlDsaPublicKey(held));

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not sign with the private half", exception.Message);
    }

    [PlatformFact("ML-DSA", requiresSupport: false)]
    public async Task ProveAsync_WhenThePlatformLacksMlDsa_ThrowsPlatformNotSupported()
    {
        var remoteKey = CreateRemoteMlDsaKey(
            CreateSubjectPublicKeyInfo(
                "2.16.840.1.101.3.4.3.18",
                MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes
            )
        );

        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    [PlatformFact("ML-KEM")]
    public async Task ProveAsync_WhenTheServiceDecapsulatesWithTheKey_Completes()
    {
        using var held = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        SetupDecapsulate(held);
        var remoteKey = CreateRemoteMlKemKey(ExportMlKemPublicKey(held));

        await Prover.ProveAsync(remoteKey, CancellationToken.None);
    }

    [PlatformFact("ML-KEM")]
    public async Task ProveAsync_WhenTheServiceDecapsulatesWithAnotherKey_ThrowsRefused()
    {
        using var held = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var other = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        SetupDecapsulate(other);
        var remoteKey = CreateRemoteMlKemKey(ExportMlKemPublicKey(held));

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not decapsulate with the private half", exception.Message);
    }

    [PlatformFact("ML-KEM")]
    public async Task ProveAsync_WhenTheServiceRefusesTheCiphertext_ThrowsRefused()
    {
        using var held = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        SetupDecapsulateReturns(() =>
            ValueTask.FromException<int>(new CryptographicException("invalid ciphertext"))
        );
        var remoteKey = CreateRemoteMlKemKey(ExportMlKemPublicKey(held));

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not decapsulate with the private half", exception.Message);
    }

    [PlatformFact("ML-KEM")]
    public async Task ProveAsync_WhenTheServiceFailsToDecapsulate_PropagatesItsException()
    {
        using var held = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        SetupDecapsulateReturns(() => ValueTask.FromException<int>(new IOException("unreachable")));
        var remoteKey = CreateRemoteMlKemKey(ExportMlKemPublicKey(held));

        await Assert.ThrowsAsync<IOException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    [PlatformFact("ML-KEM")]
    public async Task ProveAsync_WhenTheServiceReportsAShortSharedSecret_PropagatesTheIntegrityFailure()
    {
        using var held = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        SetupDecapsulateReturns(() => ValueTask.FromResult(31));
        var remoteKey = CreateRemoteMlKemKey(ExportMlKemPublicKey(held));

        await Assert.ThrowsAsync<IOException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    [PlatformFact("ML-KEM", requiresSupport: false)]
    public async Task ProveAsync_WhenThePlatformLacksMlKem_ThrowsPlatformNotSupported()
    {
        var remoteKey = CreateRemoteMlKemKey(
            CreateSubjectPublicKeyInfo(
                "2.16.840.1.101.3.4.4.2",
                MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes
            )
        );

        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    [PlatformFact("SLH-DSA", requiresSupport: false)]
    public async Task ProveAsync_WhenThePlatformLacksSlhDsa_ThrowsPlatformNotSupported()
    {
        var remoteKey = CreateRemoteSlhDsaKey(
            CreateSubjectPublicKeyInfo("2.16.840.1.101.3.4.3.20", 32)
        );

        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    // .NET's SlhDsa type is [Experimental] (SYSLIB5006), but FIPS 205 fixes the algorithm.
#pragma warning disable SYSLIB5006
    [PlatformFact("SLH-DSA")]
    public async Task ProveAsync_WhenTheServiceSignsSlhDsaWithTheKey_Completes()
    {
        using var held = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        SetupSignSlhDsa(held);
        var remoteKey = CreateRemoteSlhDsaKey(ExportSlhDsaPublicKey(held));

        await Prover.ProveAsync(remoteKey, CancellationToken.None);
    }

    [PlatformFact("SLH-DSA")]
    public async Task ProveAsync_WhenTheServiceSignsSlhDsaWithAnotherKey_ThrowsRefused()
    {
        using var held = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        using var other = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        SetupSignSlhDsa(other);
        var remoteKey = CreateRemoteSlhDsaKey(ExportSlhDsaPublicKey(held));

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not sign with the private half", exception.Message);
    }

    [PlatformFact("SLH-DSA")]
    public async Task ProveAsync_WhenTheServiceRefusesTheSlhDsaChallenge_ThrowsRefused()
    {
        using var held = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        SetupSignFails(new CryptographicException("invalid request"));
        var remoteKey = CreateRemoteSlhDsaKey(ExportSlhDsaPublicKey(held));

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not sign with the private half", exception.Message);
    }

    [PlatformFact("SLH-DSA")]
    public async Task ProveAsync_WhenTheServiceFailsToSignSlhDsa_PropagatesItsException()
    {
        using var held = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        SetupSignFails(new IOException("unreachable"));
        var remoteKey = CreateRemoteSlhDsaKey(ExportSlhDsaPublicKey(held));

        await Assert.ThrowsAsync<IOException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    [PlatformFact("SLH-DSA")]
    public async Task ProveAsync_WhenTheServiceReportsAShortSlhDsaSignature_ThrowsRefused()
    {
        using var held = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        SetupSignSlhDsaReportingOneByteLess(held);
        var remoteKey = CreateRemoteSlhDsaKey(ExportSlhDsaPublicKey(held));

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not sign with the private half", exception.Message);
    }
#pragma warning restore SYSLIB5006

    [Fact]
    public async Task ProveAsync_WhenTheServiceDecryptsWithTheKey_Completes()
    {
        SetupDecrypt(HeldRsa);
        var remoteKey = CreateRemoteRsaKey();

        await Prover.ProveAsync(remoteKey, CancellationToken.None);
    }

    [Fact]
    public async Task ProveAsync_WhenTheServiceDecryptsWithAnotherKey_ThrowsRefused()
    {
        SetupDecrypt(OtherRsa);
        var remoteKey = CreateRemoteRsaKey();

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("does not decrypt with the private half", exception.Message);
    }

    [Fact]
    public async Task ProveAsync_WhenTheServiceFails_PropagatesItsException()
    {
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(() => ValueTask.FromException<int>(new IOException("unreachable")))
            .Verifiable(Times.Once());
        var remoteKey = CreateRemoteEccKey(Es256Row);

        await Assert.ThrowsAsync<IOException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task ProveAsync_WhenTheKeyIsNotRemote_Throws()
    {
        var localKey = SecretKeyFactory.CreateEccSpki(
            CreateMetadata(),
            HeldEcdsa.ExportSubjectPublicKeyInfo()
        );

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Prover.ProveAsync(localKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task ProveAsync_WhenTheAlgorithmIsNotRegistered_ThrowsRefused()
    {
        var remoteKey = CreateRemoteEccKey(UnregisteredRow);

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Prover.ProveAsync(remoteKey, CancellationToken.None)
        );

        Assert.Contains("'XX999'", exception.Message);
    }

    #endregion
}
