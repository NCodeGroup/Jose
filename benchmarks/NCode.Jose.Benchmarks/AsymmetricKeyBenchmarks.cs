// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Measures where the time of one asymmetric signature goes, for <c>RS256</c>, <c>ES256</c> and, where the platform
/// supports ML-DSA, <c>ML-DSA-65</c>: the signature algorithm's own signing and verification, the export of the
/// private and of the public key into a new platform object, which the algorithm makes for each signing, and the
/// platform's signing and verification with an object held across operations.
/// </summary>
[MemoryDiagnoser]
public class AsymmetricKeyBenchmarks
{
    /// <summary>
    /// The name of the RSA algorithm.
    /// </summary>
    private const string Rs256 = "RS256";

    /// <summary>
    /// The name of the ML-DSA algorithm.
    /// </summary>
    private const string MlDsa65 = "ML-DSA-65";

    /// <summary>
    /// Gets the names of the algorithms to measure, which include <c>ML-DSA-65</c> only where the platform supports it.
    /// </summary>
    public static IEnumerable<string> AlgorithmNames
    {
        get
        {
            yield return Rs256;
            yield return BenchmarkInputs.Es256;
            if (MLDsa.IsSupported)
                yield return MlDsa65;
        }
    }

    /// <summary>
    /// Gets the bytes that are signed and verified.
    /// </summary>
    private static byte[] Data { get; } = SecureEncoding.UTF8.GetBytes(BenchmarkInputs.Payload);

    /// <summary>
    /// Initializes a new instance of the <see cref="AsymmetricKeyBenchmarks"/> class.
    /// </summary>
    public AsymmetricKeyBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        var provider = services.BuildServiceProvider();

        KeyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        Algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
    }

    /// <summary>
    /// Gets or sets the name of the algorithm whose keys are measured.
    /// </summary>
    [ParamsSource(nameof(AlgorithmNames))]
    public string Algorithm { get; set; } = Rs256;

    /// <summary>
    /// Gets the factory that makes the keys.
    /// </summary>
    private ISecretKeyFactory KeyFactory { get; }

    /// <summary>
    /// Gets the algorithms that sign and verify.
    /// </summary>
    private IAlgorithmCollection Algorithms { get; }

    /// <summary>
    /// Gets or sets the signature algorithm of <see cref="Algorithm"/>, which <see cref="Setup"/> sets.
    /// </summary>
    private SignatureAlgorithm SignatureAlgorithm
    {
        get => field ?? throw new InvalidOperationException("Setup has not run.");
        set;
    }

    /// <summary>
    /// Gets or sets the key that holds the private half, which <see cref="Setup"/> makes.
    /// </summary>
    private SecretKey PrivateKey
    {
        get => field ?? throw new InvalidOperationException("Setup has not run.");
        set;
    }

    /// <summary>
    /// Gets or sets the key that holds only the public half, which <see cref="Setup"/> makes.
    /// </summary>
    private SecretKey PublicKey
    {
        get => field ?? throw new InvalidOperationException("Setup has not run.");
        set;
    }

    /// <summary>
    /// Gets or sets the buffer that each signing writes its signature to.
    /// </summary>
    private byte[] SignatureBuffer { get; set; } = [];

    /// <summary>
    /// Gets or sets the signature of <see cref="Data"/> that each verification verifies.
    /// </summary>
    private byte[] Signature { get; set; } = [];

    /// <summary>
    /// Gets or sets the platform object of the private key, held across operations.
    /// </summary>
    private IDisposable? HeldPrivateKey { get; set; }

    /// <summary>
    /// Gets or sets the platform object of the public key, held across operations.
    /// </summary>
    private IDisposable? HeldPublicKey { get; set; }

    /// <summary>
    /// Makes the keys, the signature and the held platform objects of <see cref="Algorithm"/>.
    /// </summary>
    [GlobalSetup]
    public void Setup()
    {
        (SignatureAlgorithm, PrivateKey, PublicKey) = CreateKeys(Algorithm);

        var signatureSizeBytes = SignatureAlgorithm.GetSignatureSizeBytes(PrivateKey.KeySizeBits);
        SignatureBuffer = new byte[signatureSizeBytes];
        if (!SignatureAlgorithm.TrySign(PrivateKey, Data, SignatureBuffer, out var bytesWritten))
            throw new InvalidOperationException($"{Algorithm} did not sign.");

        Signature = SignatureBuffer[..bytesWritten];
        HeldPrivateKey = ExportPlatformKey(PrivateKey);
        HeldPublicKey = ExportPlatformKey(PublicKey);
    }

    /// <summary>
    /// Disposes the held platform objects.
    /// </summary>
    [GlobalCleanup]
    public void Cleanup()
    {
        HeldPrivateKey?.Dispose();
        HeldPublicKey?.Dispose();
    }

    /// <summary>
    /// Signs the data through the signature algorithm, which exports the private key for the operation.
    /// </summary>
    /// <returns><see langword="true"/> when the signature was written.</returns>
    [Benchmark]
    public bool Sign() => SignatureAlgorithm.TrySign(PrivateKey, Data, SignatureBuffer, out _);

    /// <summary>
    /// Verifies the signature through the signature algorithm with the key that holds only its public half, which
    /// verifies with a platform object it keeps across verifications.
    /// </summary>
    /// <returns><see langword="true"/> when the signature is valid.</returns>
    [Benchmark]
    public bool Verify() => SignatureAlgorithm.Verify(PublicKey, Data, Signature);

    /// <summary>
    /// Exports the private key into a new platform object and disposes it.
    /// </summary>
    [Benchmark]
    public void ExportPrivateKey()
    {
        using var key = ExportPlatformKey(PrivateKey);
    }

    /// <summary>
    /// Exports the public key into a new platform object and disposes it.
    /// </summary>
    [Benchmark]
    public void ExportPublicKey()
    {
        using var key = ExportPlatformKey(PublicKey);
    }

    /// <summary>
    /// Signs the data with the platform object of the private key that <see cref="Setup"/> exported.
    /// </summary>
    /// <returns><see langword="true"/> when the signature was written.</returns>
    [Benchmark]
    public bool SignWithHeldKey()
    {
        switch (HeldPrivateKey)
        {
            case RSA rsa:
                return rsa.TrySignData(
                    Data,
                    SignatureBuffer,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1,
                    out _
                );
            case ECDsa ecdsa:
                return ecdsa.TrySignData(Data, SignatureBuffer, HashAlgorithmName.SHA256, out _);
            case MLDsa mlDsa:
                mlDsa.SignData(Data, SignatureBuffer.AsSpan());
                return true;
            default:
                throw new InvalidOperationException($"No platform key is held for {Algorithm}.");
        }
    }

    /// <summary>
    /// Verifies the signature with the platform object of the public key that <see cref="Setup"/> exported.
    /// </summary>
    /// <returns><see langword="true"/> when the signature is valid.</returns>
    [Benchmark]
    public bool VerifyWithHeldKey() =>
        HeldPublicKey switch
        {
            RSA rsa => rsa.VerifyData(
                Data,
                Signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            ),
            ECDsa ecdsa => ecdsa.VerifyData(Data, Signature, HashAlgorithmName.SHA256),
            MLDsa mlDsa => mlDsa.VerifyData(Data, Signature),
            _ => throw new InvalidOperationException($"No platform key is held for {Algorithm}."),
        };

    /// <summary>
    /// Exports a key into a new platform object, which its caller disposes.
    /// </summary>
    /// <param name="key">The RSA, EC or AKP key to export.</param>
    /// <returns>The new <see cref="RSA"/>, <see cref="ECDsa"/> or <see cref="MLDsa"/>.</returns>
    private static IDisposable ExportPlatformKey(SecretKey key) =>
        key switch
        {
            RsaSecretKey rsaKey => rsaKey.ExportRSA(),
            EccSecretKey eccKey => eccKey.ExportECDsa(),
            AkpSecretKey akpKey => akpKey.ExportMLDsa(),
            _ => throw new InvalidOperationException($"No platform key is made for {key.KeyType}."),
        };

    /// <summary>
    /// Makes the signature algorithm and the keys of an algorithm.
    /// </summary>
    /// <param name="algorithmName">The name of the algorithm.</param>
    /// <returns>The signature algorithm, the key that holds the private half and the key that holds only the public
    /// half.</returns>
    private (SignatureAlgorithm Algorithm, SecretKey Private, SecretKey Public) CreateKeys(
        string algorithmName
    )
    {
        if (!Algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm))
            throw new InvalidOperationException($"{algorithmName} is not registered.");

        var (privateKey, publicKey) = algorithmName switch
        {
            Rs256 => CreateRsaKeys(),
            BenchmarkInputs.Es256 => CreateEcKeys(),
            MlDsa65 => CreateMlDsaKeys(),
            _ => throw new InvalidOperationException($"No key is made for {algorithmName}."),
        };
        return (algorithm, privateKey, publicKey);
    }

    /// <summary>
    /// Makes the keys of <c>RS256</c>.
    /// </summary>
    /// <returns>The private key and the public key.</returns>
    private (SecretKey Private, SecretKey Public) CreateRsaKeys()
    {
        using var rsa = RSA.Create(BenchmarkInputs.RsaKeySizeBits);
        var metadata = new KeyMetadata { KeyId = BenchmarkInputs.RsaKeyId };
        return (KeyFactory.CreateRsa(metadata, rsa), KeyFactory.CreateRsaPublicKey(metadata, rsa));
    }

    /// <summary>
    /// Makes the keys of <c>ES256</c>.
    /// </summary>
    /// <returns>The private key and the public key.</returns>
    private (SecretKey Private, SecretKey Public) CreateEcKeys()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = BenchmarkInputs.EcKeyId };
        return (
            KeyFactory.CreateEcc(metadata, ecdsa),
            KeyFactory.CreateEccPublicKey(metadata, ecdsa)
        );
    }

    /// <summary>
    /// Makes the keys of <c>ML-DSA-65</c>.
    /// </summary>
    /// <returns>The private key and the public key.</returns>
    private (SecretKey Private, SecretKey Public) CreateMlDsaKeys()
    {
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var metadata = new KeyMetadata { KeyId = BenchmarkInputs.MlDsaKeyId };
        return (
            KeyFactory.CreateAkp(metadata, mlDsa),
            KeyFactory.CreateAkpPublicKey(metadata, mlDsa)
        );
    }
}
