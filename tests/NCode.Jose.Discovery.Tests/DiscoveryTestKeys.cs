// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Builds the signing keys and the JWK Set documents the tests serve.
/// </summary>
public static class DiscoveryTestKeys
{
    /// <summary>
    /// Creates a P-256 signing key for <c>ES256</c> with the key identifier.
    /// </summary>
    public static SecretKey CreateSigningKey(IServiceProvider services, string keyId)
    {
        var factory = services.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return factory.CreateEcc(new KeyMetadata { KeyId = keyId, Algorithm = "ES256" }, ecdsa);
    }

    /// <summary>
    /// Writes the public half of each key as a JWK Set document.
    /// </summary>
    public static string CreateKeySet(IServiceProvider services, params IEnumerable<SecretKey> keys)
    {
        var catalog = services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var members = new List<string>();
        foreach (var key in keys)
        {
            Assert.True(catalog.TryGet(key.KeyType, out var projection));
            var publicKey = projection.ExportPublicKey(key);
            Assert.NotNull(publicKey);
            members.Add(publicKey.ToJsonString());
        }

        return $$"""{"keys":[{{string.Join(",", members)}}]}""";
    }
}
