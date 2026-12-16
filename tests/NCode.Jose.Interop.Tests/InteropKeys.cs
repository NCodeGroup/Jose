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
    /// The kind of a 2048-bit RSA key pair.
    /// </summary>
    public const string RsaKind = "RSA";

    /// <summary>
    /// The kind of an elliptic-curve key pair on P-256.
    /// </summary>
    public const string P256Kind = "P-256";

    /// <summary>
    /// The kind of an elliptic-curve key pair on P-384.
    /// </summary>
    public const string P384Kind = "P-384";

    /// <summary>
    /// The <c>kid</c> of the key that signs a token.
    /// </summary>
    public const string SigningKeyId = "sig-1";

    /// <summary>
    /// The <c>kid</c> of the key that a token is encrypted to.
    /// </summary>
    public const string EncryptionKeyId = "enc-1";

    /// <summary>
    /// Creates a key pair of a kind: <see cref="RsaKind"/>, <see cref="P256Kind"/> or <see cref="P384Kind"/>.
    /// </summary>
    /// <param name="kind">The kind of key pair.</param>
    /// <returns>The new key pair, which the caller disposes.</returns>
    public static AsymmetricAlgorithm Create(string kind) =>
        kind switch
        {
            RsaKind => RSA.Create(2048),
            P256Kind => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            P384Kind => ECDsa.Create(ECCurve.NamedCurves.nistP384),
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
    /// Creates a new key pair that holds the public key of a pair alone.
    /// </summary>
    /// <param name="pair">The key pair.</param>
    /// <returns>The new public key, which the caller disposes.</returns>
    public static AsymmetricAlgorithm CreatePublic(AsymmetricAlgorithm pair) =>
        pair switch
        {
            RSA rsa => RSA.Create(rsa.ExportParameters(false)),
            ECDsa ecdsa => ECDsa.Create(ecdsa.ExportParameters(false)),
            _ => throw new ArgumentOutOfRangeException(nameof(pair), pair, null),
        };

    /// <summary>
    /// Creates the Microsoft.IdentityModel key that wraps a pair, which holds its private key unless it comes from
    /// <see cref="CreatePublic"/>. The key never disposes the pair, which the caller keeps and disposes.
    /// </summary>
    /// <param name="pair">The key pair.</param>
    /// <param name="keyId">The key's <c>kid</c>.</param>
    /// <returns>The key.</returns>
    public static SecurityKey ToSecurityKey(AsymmetricAlgorithm pair, string keyId) =>
        pair switch
        {
            RSA rsa => new RsaSecurityKey(rsa) { KeyId = keyId },
            ECDsa ecdsa => new ECDsaSecurityKey(ecdsa) { KeyId = keyId },
            _ => throw new ArgumentOutOfRangeException(nameof(pair), pair, null),
        };
}
