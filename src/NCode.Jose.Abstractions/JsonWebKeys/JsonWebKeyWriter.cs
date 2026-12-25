// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json.Nodes;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Writes the members that every JSON Web Key projection adds to a public JSON Web Key it exports, whatever its key
/// type: the key's <c>kid</c>, <c>use</c> and <c>alg</c>, and the <c>x5c</c> and <c>x5t#S256</c> of its
/// certificate. A projection writes its key type's own members, then calls these.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1592 and ADR-1714.
[PublicAPI]
public static class JsonWebKeyWriter
{
    /// <summary>
    /// Writes the <c>kid</c>, <c>use</c> and <c>alg</c> members of <paramref name="jwk"/> from the metadata of
    /// <paramref name="key"/> (RFC 7517 §4.2, §4.4 and §4.5), leaving out each that the metadata has no value for.
    /// The <c>alg</c> member is written only when <paramref name="jwk"/> has none, so a key type whose own members
    /// fix the algorithm, such as <c>AKP</c>, keeps it.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="key">The key whose public half the JSON Web Key holds.</param>
    public static void AddKeyMetadata(JsonObject jwk, SecretKey key)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        ArgumentNullException.ThrowIfNull(key);

        var metadata = key.Metadata;
        AddIfPresent(jwk, JsonWebKeyParameterNames.KeyId, metadata.KeyId);
        AddIfPresent(jwk, JsonWebKeyParameterNames.PublicKeyUse, metadata.Use);
        if (!jwk.ContainsKey(JsonWebKeyParameterNames.Algorithm))
            AddIfPresent(jwk, JsonWebKeyParameterNames.Algorithm, metadata.Algorithm);
    }

    /// <summary>
    /// Writes the <c>x5c</c> member of <paramref name="jwk"/>, the key's certificate then its issuers, each the
    /// base64 of its DER (RFC 7517 §4.7), and its <c>x5t#S256</c> member, the base64url SHA-256 hash of the key's
    /// certificate (RFC 7517 §4.9), when <paramref name="key"/> carries a certificate, and writes neither otherwise.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="key">The key whose public half the JSON Web Key holds.</param>
    /// <exception cref="InvalidOperationException">The hash of the key's certificate cannot be computed.</exception>
    // See ADR-1714.
    public static void AddCertificate(JsonObject jwk, AsymmetricSecretKey key)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        ArgumentNullException.ThrowIfNull(key);

        if (!key.HasCertificate)
            return;

        var chain = new JsonArray();
        foreach (var certificate in key.CertificateChainRawData)
        {
            JsonNode? encoded = BinaryTextEncoding.EncodeToString(
                certificate.Span,
                BinaryTextFormat.Base64
            );
            chain.Add(encoded);
        }

        jwk[JsonWebKeyParameterNames.X509CertificateChain] = chain;

        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        var hashed = key.TryComputeCertificateHash(HashAlgorithmName.SHA256, hash, out _);
        if (!hashed)
            throw new InvalidOperationException("The certificate hash could not be computed.");
        jwk[JsonWebKeyParameterNames.X509CertificateSha256Thumbprint] =
            BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64UrlStrict);
    }

    /// <summary>
    /// Sets the member <paramref name="name"/> of <paramref name="jwk"/> to <paramref name="value"/> when the value is
    /// neither <c>null</c> nor empty, and leaves the member out otherwise.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="name">The member's name, such as <c>kid</c>.</param>
    /// <param name="value">The member's value, or <c>null</c> when the key has none.</param>
    private static void AddIfPresent(JsonObject jwk, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
            jwk[name] = value;
    }
}
