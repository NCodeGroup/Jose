// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.Json;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;

namespace NCode.Jose.JsonWebKeys;

// See the note on AkpSecretKey: ML-DSA PKCS#8 / SPKI DER is [Experimental] (SYSLIB5006) but spec-fixed (RFC 9881). See ADR-1118.
#pragma warning disable SYSLIB5006

/// <summary>
/// The <see cref="IJsonWebKeyProjection"/> for <c>AKP</c> (Algorithm Key Pair) keys backing post-quantum <c>ML-DSA</c>
/// signatures: it exports the public half of an <see cref="AkpSecretKey"/> as a <c>kty</c>=<c>AKP</c> JSON Web Key and
/// reads a public one into a <c>PUBLIC KEY</c> PEM.
/// </summary>
// See ADR-1592.
internal sealed class AkpJsonWebKeyProjection : IJsonWebKeyProjection
{
    /// <summary>
    /// Gets the ML-DSA parameter sets whose names an <c>AKP</c> JSON Web Key's <c>alg</c> may carry.
    /// <c>NCode.Jose.Secrets</c> lists the same sets in <c>MlDsaParameterSets</c>, but that type is internal to it, so
    /// the projection lists them itself.
    /// </summary>
    private static MLDsaAlgorithm[] ParameterSets { get; } =
    [MLDsaAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa87];

    /// <inheritdoc />
    public string KeyType => SecretKeyTypes.Akp;

    /// <inheritdoc />
    public JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Akp;

    /// <inheritdoc />
    public JsonWebKey? ExportPublicKey(SecretKey secretKey)
    {
        if (secretKey is not AkpSecretKey akp)
            return null;

        using var publicKeyLease = BufferFactory.Rent(
            akp.Algorithm.PublicKeySizeInBytes,
            isSensitive: false,
            out Span<byte> publicKey
        );
        var writer = new FixedSpanBufferWriter<byte>(publicKey);
        akp.ExportPublicKey(ref writer);

        var jwk = new JsonObject
        {
            [JsonWebKeyParameterNames.KeyType] = JsonWebKeyTypeDescriptors.Akp.Name,
            [JsonWebKeyParameterNames.Algorithm] = akp.AlgorithmName,
            [JsonWebKeyParameterNames.PublicKey] = BinaryTextEncoding.EncodeToString(
                publicKey,
                BinaryTextFormat.Base64UrlStrict
            ),
        };
        JsonWebKeyProjectionSupport.AddIfPresent(
            jwk,
            JsonWebKeyParameterNames.KeyId,
            akp.Metadata.KeyId
        );
        JsonWebKeyProjectionSupport.AddIfPresent(
            jwk,
            JsonWebKeyParameterNames.PublicKeyUse,
            akp.Metadata.Use
        );

        return new JsonWebKey(jwk, JsonWebKeyTypeDescriptors.Akp);
    }

    /// <inheritdoc />
    public SecretKeyImportParameters ReadPublicKey(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException(
                "The supplied JWK material is not a JSON object.",
                nameof(element)
            );

        if (
            !element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.KeyType, out var kty)
            || kty != JsonWebKeyTypeDescriptors.Akp.Name
        )
            throw new ArgumentException("The supplied JWK is not an 'AKP' key.", nameof(element));

        // A JWK carrying any private or secret component is rejected: only public keys may be imported.
        if (JsonWebKey.ContainsPrivateKeyMaterial(element, JsonWebKeyTypeDescriptors.Akp))
            throw new ArgumentException(
                "Importing private key material is not supported; supply a public JWK.",
                nameof(element)
            );

        if (
            !element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.Algorithm, out var alg)
            || ParameterSets.FirstOrDefault(candidate => candidate.Name == alg) is not { } algorithm
        )
            throw new ArgumentException(
                "The supplied AKP JWK has an unsupported or missing 'alg'.",
                nameof(element)
            );

        if (!element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.PublicKey, out var pub))
            throw new ArgumentException(
                "The supplied AKP JWK is missing the 'pub' member.",
                nameof(element)
            );

        byte[] publicKey;
        try
        {
            publicKey = BinaryTextEncoding.DecodeToArray(pub, BinaryTextFormat.Base64UrlStrict);
        }
        catch (FormatException exception)
        {
            throw new ArgumentException(
                "The AKP JWK 'pub' member is not valid base64url.",
                exception
            );
        }

        if (publicKey.Length != algorithm.PublicKeySizeInBytes)
            throw new ArgumentException(
                $"The AKP JWK 'pub' member has the wrong length for '{algorithm.Name}'.",
                nameof(element)
            );

        using var key = MLDsa.ImportMLDsaPublicKey(algorithm, publicKey);
        var subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();
        return new SecretKeyImportParameters
        {
            Format = SecretKeyImportFormats.Pem,
            KeyMaterial = PemEncoding.WriteString(
                JsonWebKeyProjectionSupport.PublicKeyPemLabel,
                subjectPublicKeyInfo
            ),
        };
    }
}
