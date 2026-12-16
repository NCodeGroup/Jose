// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.EdDsa;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Benchmarks;

// BenchmarkDotNet calls a setup or benchmark method with no argument and awaits the Task or ValueTask it returns.
#pragma warning disable NCJ0002, NCJ0003

/// <summary>
/// Measures a compact JWS signing and its verification for one algorithm of each signature family: <c>HS256</c>,
/// <c>RS256</c>, <c>ES256</c>, <c>Ed25519</c> and, where the platform supports ML-DSA, <c>ML-DSA-65</c>.
/// </summary>
[MemoryDiagnoser]
public class JwsBenchmarks
{
    /// <summary>
    /// The claims that each benchmark signs.
    /// </summary>
    private const string Payload = """{"sub":"alice","scope":"read write"}""";

    /// <summary>
    /// The name of the HMAC algorithm.
    /// </summary>
    private const string Hs256 = "HS256";

    /// <summary>
    /// The name of the RSA algorithm.
    /// </summary>
    private const string Rs256 = "RS256";

    /// <summary>
    /// The name of the ECDSA algorithm.
    /// </summary>
    private const string Es256 = "ES256";

    /// <summary>
    /// The name of the EdDSA algorithm.
    /// </summary>
    private const string Ed25519 = "Ed25519";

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
            yield return Hs256;
            yield return Rs256;
            yield return Es256;
            yield return Ed25519;
            if (MLDsa.IsSupported)
                yield return MlDsa65;
        }
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JwsBenchmarks"/> class.
    /// </summary>
    public JwsBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        var provider = services.BuildServiceProvider();

        Serializer = provider.GetRequiredService<IJoseSerializer>();
        KeyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        KeyTypes = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        Algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        (Encoder, VerificationKey) = CreateSigning(Hs256);
    }

    /// <summary>
    /// Gets or sets the name of the algorithm that signs and verifies the JWS.
    /// </summary>
    [ParamsSource(nameof(AlgorithmNames))]
    public string Algorithm { get; set; } = Hs256;

    /// <summary>
    /// Gets the serializer that verifies the JWS.
    /// </summary>
    private IJoseSerializer Serializer { get; }

    /// <summary>
    /// Gets the factory that makes the keys.
    /// </summary>
    private ISecretKeyFactory KeyFactory { get; }

    /// <summary>
    /// Gets the catalog that holds the OKP key type.
    /// </summary>
    private ISecretKeyTypeCatalog KeyTypes { get; }

    /// <summary>
    /// Gets the algorithms that sign the JWS.
    /// </summary>
    private IAlgorithmCollection Algorithms { get; }

    /// <summary>
    /// Gets or sets the encoder that signs the payload with <see cref="Algorithm"/>.
    /// </summary>
    private JoseEncoder Encoder { get; set; }

    /// <summary>
    /// Gets or sets the key that a verifier holds for <see cref="Algorithm"/>.
    /// </summary>
    private SecretKey VerificationKey { get; set; }

    /// <summary>
    /// Gets or sets the JWS that <see cref="Verify"/> verifies.
    /// </summary>
    private string Jws { get; set; } = string.Empty;

    /// <summary>
    /// Makes the encoder, the verification key and the JWS for <see cref="Algorithm"/>.
    /// </summary>
    /// <returns>A task that completes when the JWS is made.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        (Encoder, VerificationKey) = CreateSigning(Algorithm);
        Jws = await Encoder.EncodeAsync(Payload, CancellationToken.None);
    }

    /// <summary>
    /// Signs the payload as a compact JWS.
    /// </summary>
    /// <returns>A task whose result is the compact JWS.</returns>
    [Benchmark]
    public ValueTask<string> Sign() => Encoder.EncodeAsync(Payload, CancellationToken.None);

    /// <summary>
    /// Verifies the JWS and decodes its payload.
    /// </summary>
    /// <returns>A task whose result is the decoded payload.</returns>
    [Benchmark]
    public ValueTask<string> Verify() =>
        Serializer.DecodeAsync(Jws, VerificationKey, CancellationToken.None);

    /// <summary>
    /// Makes the encoder and the verification key of an algorithm.
    /// </summary>
    /// <param name="algorithmName">The name of the algorithm.</param>
    /// <returns>The encoder that signs with the algorithm, and the key that verifies what it signs.</returns>
    private (JoseEncoder Encoder, SecretKey VerificationKey) CreateSigning(string algorithmName)
    {
        if (!Algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm))
            throw new InvalidOperationException($"{algorithmName} is not registered.");

        var (signingKey, verificationKey) = algorithmName switch
        {
            Hs256 => CreateHmacKeys(),
            Rs256 => CreateRsaKeys(),
            Es256 => CreateEcKeys(),
            Ed25519 => CreateOkpKeys(),
            MlDsa65 => CreateMlDsaKeys(),
            _ => throw new InvalidOperationException($"No key is made for {algorithmName}."),
        };
        var credentials = new JoseSigningCredentials(signingKey, algorithm);
        var encoder = Serializer.CreateEncoder(new JoseSigningParameters(credentials));
        return (encoder, verificationKey);
    }

    /// <summary>
    /// Makes the key of <c>HS256</c>, which signs and verifies.
    /// </summary>
    /// <returns>The signing key and the verification key, which are the same key.</returns>
    private (SecretKey Signing, SecretKey Verification) CreateHmacKeys()
    {
        var keyBytes = new byte[32];
        new Random(8032).NextBytes(keyBytes);
        var key = KeyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        return (key, key);
    }

    /// <summary>
    /// Makes the keys of <c>RS256</c>.
    /// </summary>
    /// <returns>The private key and the public key.</returns>
    private (SecretKey Signing, SecretKey Verification) CreateRsaKeys()
    {
        using var rsa = RSA.Create(2048);
        var metadata = new KeyMetadata { KeyId = "rsa-1" };
        return (KeyFactory.CreateRsa(metadata, rsa), KeyFactory.CreateRsaPublicKey(metadata, rsa));
    }

    /// <summary>
    /// Makes the keys of <c>ES256</c>.
    /// </summary>
    /// <returns>The private key and the public key.</returns>
    private (SecretKey Signing, SecretKey Verification) CreateEcKeys()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = "ec-1" };
        return (
            KeyFactory.CreateEcc(metadata, ecdsa),
            KeyFactory.CreateEccPublicKey(metadata, ecdsa)
        );
    }

    /// <summary>
    /// Makes the key of <c>Ed25519</c>, which signs and verifies with the public key it holds.
    /// </summary>
    /// <returns>The signing key and the verification key, which are the same key.</returns>
    private (SecretKey Signing, SecretKey Verification) CreateOkpKeys()
    {
        var key = OkpKeys.GenerateEd25519(KeyTypes, new KeyMetadata { KeyId = "okp-1" });
        return (key, key);
    }

    /// <summary>
    /// Makes the keys of <c>ML-DSA-65</c>.
    /// </summary>
    /// <returns>The private key and the public key.</returns>
    private (SecretKey Signing, SecretKey Verification) CreateMlDsaKeys()
    {
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var metadata = new KeyMetadata { KeyId = "ml-dsa-1" };
        return (
            KeyFactory.CreateAkp(metadata, mlDsa),
            KeyFactory.CreateAkpPublicKey(metadata, mlDsa)
        );
    }
}
#pragma warning restore NCJ0002, NCJ0003
