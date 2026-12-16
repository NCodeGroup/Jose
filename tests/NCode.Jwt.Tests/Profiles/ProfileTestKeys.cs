// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

/// <summary>
/// Creates the keys and the credentials that the token profile tests sign and encrypt with.
/// </summary>
internal static class ProfileTestKeys
{
    /// <summary>
    /// Creates an HMAC key of 64 random bytes, long enough for <c>HS256</c>, <c>HS384</c> and <c>HS512</c>.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The new key.</returns>
    public static SecretKey CreateSigningKey(ServiceProvider provider) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(64)
            );

    /// <summary>
    /// Creates a key of 32 random bytes, to encrypt with <c>dir</c> and <c>A256GCM</c>.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The new key.</returns>
    public static SecretKey CreateEncryptionKey(ServiceProvider provider) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "aes-1" },
                RandomNumberGenerator.GetBytes(32)
            );

    /// <summary>
    /// Creates <c>HS256</c> credentials over a new key from <see cref="CreateSigningKey"/>.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory and the algorithms.</param>
    /// <returns>The new credentials.</returns>
    public static JoseSigningCredentials CreateSigningCredentials(ServiceProvider provider)
    {
        var key = CreateSigningKey(provider);
        return CreateSigningCredentials(provider, key);
    }

    /// <summary>
    /// Creates <c>HS256</c> credentials over a key.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <returns>The new credentials.</returns>
    public static JoseSigningCredentials CreateSigningCredentials(
        ServiceProvider provider,
        SecretKey key
    ) => CreateSigningCredentials(provider, key, AlgorithmNames.DigitalSignature.HmacSha256);

    /// <summary>
    /// Creates credentials that sign with a key and a signature algorithm.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="signatureAlgorithm">The name of the signature algorithm.</param>
    /// <returns>The new credentials.</returns>
    public static JoseSigningCredentials CreateSigningCredentials(
        ServiceProvider provider,
        SecretKey key,
        string signatureAlgorithm
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(signatureAlgorithm, out var algorithm));
        return new JoseSigningCredentials(key, algorithm);
    }

    /// <summary>
    /// Creates credentials that encrypt with <c>dir</c> and <c>A256GCM</c> over a new key from
    /// <see cref="CreateEncryptionKey"/>.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory and the algorithms.</param>
    /// <returns>The new credentials.</returns>
    public static JoseEncryptionCredentials CreateEncryptionCredentials(ServiceProvider provider)
    {
        var key = CreateEncryptionKey(provider);
        return CreateEncryptionCredentials(provider, key);
    }

    /// <summary>
    /// Creates credentials that encrypt with <c>dir</c> and <c>A256GCM</c> over a key.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to encrypt with.</param>
    /// <returns>The new credentials.</returns>
    public static JoseEncryptionCredentials CreateEncryptionCredentials(
        ServiceProvider provider,
        SecretKey key
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(
            algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.Direct,
                out var direct
            )
        );
        Assert.True(
            algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                out var aes256Gcm
            )
        );
        return new JoseEncryptionCredentials(key, direct, aes256Gcm);
    }
}
