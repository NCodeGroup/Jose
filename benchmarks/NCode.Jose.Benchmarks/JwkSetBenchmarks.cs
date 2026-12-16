// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.EdDsa;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Measures the parse of a JWK Set that holds an RSA, an EC and an OKP public key.
/// </summary>
[MemoryDiagnoser]
public class JwkSetBenchmarks
{
    /// <summary>
    /// Initializes a new instance of the <see cref="JwkSetBenchmarks"/> class.
    /// </summary>
    public JwkSetBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        var provider = services.BuildServiceProvider();

        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var keyTypes = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        var projections = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        using var rsa = RSA.Create(BenchmarkInputs.RsaKeySizeBits);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SecretKey[] keys =
        [
            keyFactory.CreateRsaPublicKey(
                new KeyMetadata { KeyId = BenchmarkInputs.RsaKeyId },
                rsa
            ),
            keyFactory.CreateEccPublicKey(
                new KeyMetadata { KeyId = BenchmarkInputs.EcKeyId },
                ecdsa
            ),
            OkpKeys.GenerateEd25519(keyTypes, new KeyMetadata { KeyId = BenchmarkInputs.OkpKeyId }),
        ];
        KeySet = PublicJsonWebKeys.ExportKeySet(projections, keys);
    }

    /// <summary>
    /// Gets the JWK Set that <see cref="Parse"/> parses.
    /// </summary>
    private string KeySet { get; }

    /// <summary>
    /// Parses the JWK Set.
    /// </summary>
    /// <returns>The parsed JWK Set.</returns>
    [Benchmark]
    public JsonWebKeySet Parse() => JsonWebKeySet.Parse(KeySet);
}
