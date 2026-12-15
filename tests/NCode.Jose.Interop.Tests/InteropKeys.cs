// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Interop.Tests;

/// <summary>
/// Creates key pairs and the forms of each pair that NCode.Secrets and Microsoft.IdentityModel take.
/// </summary>
internal static class InteropKeys
{
    /// <summary>
    /// Creates a key pair of a kind: <c>RSA</c> for a 2048-bit RSA key, or <c>P-256</c> or <c>P-384</c> for an
    /// elliptic-curve key on that curve.
    /// </summary>
    /// <param name="kind">The kind of key pair.</param>
    /// <returns>The new key pair, which the caller disposes.</returns>
    public static AsymmetricAlgorithm Create(string kind) =>
        kind switch
        {
            "RSA" => RSA.Create(2048),
            "P-256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            "P-384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
        };

    /// <summary>
    /// Creates the NCode.Secrets key that holds the pair's private key.
    /// </summary>
    /// <param name="factory">The factory of NCode.Secrets keys.</param>
    /// <param name="pair">The key pair.</param>
    /// <param name="keyId">The key's <c>kid</c>.</param>
    /// <returns>The private key.</returns>
    public static SecretKey ToSecretKey(
        ISecretKeyFactory factory,
        AsymmetricAlgorithm pair,
        string keyId
    ) =>
        pair switch
        {
            RSA rsa => factory.CreateRsa(new KeyMetadata { KeyId = keyId }, rsa),
            ECDsa ecdsa => factory.CreateEcc(new KeyMetadata { KeyId = keyId }, ecdsa),
            _ => throw new ArgumentOutOfRangeException(nameof(pair), pair, null),
        };

    /// <summary>
    /// Creates the NCode.Secrets key that holds the pair's public key alone.
    /// </summary>
    /// <param name="factory">The factory of NCode.Secrets keys.</param>
    /// <param name="pair">The key pair.</param>
    /// <param name="keyId">The key's <c>kid</c>.</param>
    /// <returns>The public key.</returns>
    public static SecretKey ToPublicSecretKey(
        ISecretKeyFactory factory,
        AsymmetricAlgorithm pair,
        string keyId
    ) =>
        pair switch
        {
            RSA rsa => factory.CreateRsaPublicKey(new KeyMetadata { KeyId = keyId }, rsa),
            ECDsa ecdsa => factory.CreateEccPublicKey(new KeyMetadata { KeyId = keyId }, ecdsa),
            _ => throw new ArgumentOutOfRangeException(nameof(pair), pair, null),
        };

    /// <summary>
    /// Creates the Microsoft.IdentityModel key that holds the pair's private key.
    /// </summary>
    /// <param name="pair">The key pair.</param>
    /// <param name="keyId">The key's <c>kid</c>.</param>
    /// <returns>The private key.</returns>
    public static SecurityKey ToSecurityKey(AsymmetricAlgorithm pair, string keyId) =>
        pair switch
        {
            RSA rsa => new RsaSecurityKey(rsa) { KeyId = keyId },
            ECDsa ecdsa => new ECDsaSecurityKey(ecdsa) { KeyId = keyId },
            _ => throw new ArgumentOutOfRangeException(nameof(pair), pair, null),
        };

    /// <summary>
    /// Creates the Microsoft.IdentityModel key that holds the pair's public key alone.
    /// </summary>
    /// <param name="pair">The key pair.</param>
    /// <param name="keyId">The key's <c>kid</c>.</param>
    /// <returns>The public key.</returns>
    public static SecurityKey ToPublicSecurityKey(AsymmetricAlgorithm pair, string keyId) =>
        pair switch
        {
            RSA rsa => new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = keyId },
            ECDsa ecdsa => new ECDsaSecurityKey(ECDsa.Create(ecdsa.ExportParameters(false)))
            {
                KeyId = keyId,
            },
            _ => throw new ArgumentOutOfRangeException(nameof(pair), pair, null),
        };
}
