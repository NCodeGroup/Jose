// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jwk;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Provides what the JSON Web Key projections of <c>NCode.Jose</c> share: the read of a public JSON Web Key into a
/// <c>PUBLIC KEY</c> PEM or the leaf certificate of its <c>x5c</c>, and the writing of an optional JSON Web Key member.
/// </summary>
// See ADR-1592.
internal static class JsonWebKeyProjectionSupport
{
    /// <summary>
    /// Returns the import parameters of a public JSON Web Key whose key members hold the public key
    /// <paramref name="subjectPublicKeyInfo"/>: the leaf certificate of its <c>x5c</c>, in the <c>certificate</c> import
    /// format, when the key has an <c>x5c</c> member, and a <c>PUBLIC KEY</c> PEM otherwise.
    /// </summary>
    /// <param name="element">The JSON Web Key, a public key of the <c>kty</c> that <paramref name="jwkKeyType"/>
    /// names.</param>
    /// <param name="jwkKeyType">The JSON Web Key type of the projection that reads the key.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the key's public key.</param>
    /// <returns>The import parameters that the key type's descriptor imports.</returns>
    /// <exception cref="ArgumentException">The <c>x5c</c> member is not a non-empty array of certificates, or its
    /// first certificate is malformed or carries another key.</exception>
    public static SecretKeyImportParameters CreateImportParameters(
        JsonElement element,
        JsonWebKeyTypeDescriptor jwkKeyType,
        byte[] subjectPublicKeyInfo
    )
    {
        if (!element.TryGetProperty(JsonWebKeyParameterNames.X509CertificateChain, out _))
            return SecretKeyImportParameters.FromSubjectPublicKeyInfo(subjectPublicKeyInfo);

        // The first 'x5c' certificate carries the key (RFC 7517 §4.7); keeping it lets a certificate the client
        // registered or published be matched by thumbprint (RFC 8705 §2.2). The rest of the chain is not needed.
        var jwk = new JsonWebKey(element, jwkKeyType);
        if (jwk.X509CertificateChain is not [var leaf, ..])
            throw new ArgumentException(
                "The JWK 'x5c' member must be a non-empty array of base64-encoded certificates.",
                nameof(element)
            );

        EnsureCertificateCarriesKey(leaf, subjectPublicKeyInfo, nameof(element));
        return new SecretKeyImportParameters
        {
            Format = SecretKeyImportFormats.Certificate,
            KeyMaterial = leaf,
        };
    }

    /// <summary>
    /// Checks that the base64 DER certificate <paramref name="value"/> carries the public key
    /// <paramref name="subjectPublicKeyInfo"/>, and throws an <see cref="ArgumentException"/> naming
    /// <paramref name="parameterName"/> when the certificate is malformed or carries another key.
    /// </summary>
    /// <param name="value">The base64 DER certificate, the first <c>x5c</c> entry.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the JSON Web Key's public key.</param>
    /// <param name="parameterName">The name of the caller's argument that the exception reports.</param>
    private static void EnsureCertificateCarriesKey(
        string value,
        byte[] subjectPublicKeyInfo,
        string parameterName
    )
    {
        X509Certificate2 certificate;
        try
        {
            using var derLease = BinaryTextEncoding.RentDecoded(
                value,
                BinaryTextFormat.Base64,
                isSensitive: false,
                out Span<byte> der
            );
            certificate = X509CertificateLoader.LoadCertificate(der);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            throw new ArgumentException(
                "The first certificate of the JWK 'x5c' member is malformed.",
                parameterName,
                exception
            );
        }

        using (certificate)
        {
            var certificateKey = certificate.PublicKey.ExportSubjectPublicKeyInfo();
            if (!certificateKey.AsSpan().SequenceEqual(subjectPublicKeyInfo))
                throw new ArgumentException(
                    "The first certificate of the JWK 'x5c' member does not carry the JWK's public key.",
                    parameterName
                );
        }
    }

    /// <summary>
    /// Sets the member <paramref name="name"/> of <paramref name="jwk"/> to <paramref name="value"/> when the value is
    /// neither <c>null</c> nor empty, and leaves the member out otherwise.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="name">The member's name, such as <c>kid</c>.</param>
    /// <param name="value">The member's value, or <c>null</c> when the key has none.</param>
    public static void AddIfPresent(JsonObject jwk, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
            jwk[name] = value;
    }

    /// <summary>
    /// Writes the <c>x5c</c> member of <paramref name="jwk"/>, the key's certificate then its issuers, each the
    /// base64 of its DER (RFC 7517 §4.7), and its <c>x5t#S256</c> member, the base64url SHA-256 hash of the key's
    /// certificate (RFC 7517 §4.9), when <paramref name="key"/> carries a certificate, and writes neither otherwise.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="key">The key whose public half the JSON Web Key holds.</param>
    // See ADR-1714. OkpJsonWebKeyProjection.AddCertificate in NCode.Jose.EdDsa is its deliberate copy.
    public static void AddCertificate(JsonObject jwk, AsymmetricSecretKey key)
    {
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
}
