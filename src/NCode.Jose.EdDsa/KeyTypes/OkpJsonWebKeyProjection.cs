// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;

namespace NCode.Jose.EdDsa.KeyTypes;

/// <summary>
/// The <see cref="IJsonWebKeyProjection"/> for <c>OKP</c> (Octet Key Pair) keys (RFC 8037): it exports the public half
/// of an <see cref="OkpSecretKey"/> as a <c>kty</c>=<c>OKP</c> JSON Web Key and reads a public one into a
/// <c>PUBLIC KEY</c> PEM.
/// </summary>
// See ADR-1592.
internal sealed class OkpJsonWebKeyProjection : IJsonWebKeyProjection
{
    /// <inheritdoc />
    public string KeyType => OkpSecretKey.TypeName;

    /// <inheritdoc />
    public JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Okp;

    /// <inheritdoc />
    public JsonWebKey? ExportPublicKey(SecretKey secretKey)
    {
        if (
            secretKey is not OkpSecretKey okp
            || !OkpCurves.TryGetByName(okp.CurveName, out var curve)
        )
        {
            return null;
        }

        Span<byte> publicKey = stackalloc byte[curve.PublicKeySize];
        var writer = new FixedSpanBufferWriter<byte>(publicKey);
        okp.ExportPublicKey(ref writer);

        var jwk = new JsonObject
        {
            [JsonWebKeyParameterNames.KeyType] = JsonWebKeyTypeDescriptors.Okp.Name,
            [JsonWebKeyParameterNames.Curve] = okp.CurveName,
            [JsonWebKeyParameterNames.X] = BinaryTextEncoding.EncodeToString(
                publicKey,
                BinaryTextFormat.Base64UrlStrict
            ),
        };
        AddIfPresent(jwk, JsonWebKeyParameterNames.KeyId, okp.Metadata.KeyId);
        AddIfPresent(jwk, JsonWebKeyParameterNames.PublicKeyUse, okp.Metadata.Use);
        AddIfPresent(jwk, JsonWebKeyParameterNames.Algorithm, okp.Metadata.Algorithm);

        return new JsonWebKey(jwk, JsonWebKeyTypeDescriptors.Okp);
    }

    /// <inheritdoc />
    public SecretKeyImportParameters ReadPublicKey(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException(
                "The supplied JWK material is not a JSON object.",
                nameof(element)
            );
        }

        if (
            !element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.KeyType, out var kty)
            || kty != JsonWebKeyTypeDescriptors.Okp.Name
        )
        {
            throw new ArgumentException("The supplied JWK is not an 'OKP' key.", nameof(element));
        }

        // A JWK carrying any private or secret component is rejected: only public keys may be imported.
        if (JsonWebKey.ContainsPrivateKeyMaterial(element, JsonWebKeyTypeDescriptors.Okp))
        {
            throw new ArgumentException(
                "Importing private key material is not supported; supply a public JWK.",
                nameof(element)
            );
        }

        if (
            !element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.Curve, out var crv)
            || !OkpCurves.TryGetByName(crv, out var curve)
        )
        {
            throw new ArgumentException(
                "The supplied OKP JWK has an unsupported or missing 'crv'.",
                nameof(element)
            );
        }

        if (!element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.X, out var x))
        {
            throw new ArgumentException(
                "The supplied OKP JWK is missing the 'x' member.",
                nameof(element)
            );
        }

        byte[] publicKey;
        try
        {
            publicKey = BinaryTextEncoding.DecodeToArray(x, BinaryTextFormat.Base64UrlStrict);
        }
        catch (FormatException exception)
        {
            throw new ArgumentException(
                "The OKP JWK 'x' member is not valid base64url.",
                exception
            );
        }

        if (publicKey.Length != curve.PublicKeySize)
        {
            throw new ArgumentException(
                $"The OKP JWK 'x' member has the wrong length for curve '{curve.Name}'.",
                nameof(element)
            );
        }

        var subjectPublicKeyInfo = BufferFactory.CreateArrayBufferWriter();
        OkpKeyEncoder.WriteSubjectPublicKeyInfo(curve, publicKey, ref subjectPublicKeyInfo);
        var pem = PemEncoding.WriteString("PUBLIC KEY", subjectPublicKeyInfo.WrittenSpan);
        return new SecretKeyImportParameters
        {
            Format = SecretKeyImportFormats.Pem,
            KeyMaterial = pem,
        };
    }

    /// <summary>
    /// Sets the member <paramref name="name"/> of <paramref name="jwk"/> to <paramref name="value"/> when the value is
    /// neither <c>null</c> nor empty, and leaves the member out otherwise.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="name">The member's name, such as <c>kid</c>.</param>
    /// <param name="value">The member's value, or <c>null</c> when the key has none.</param>
    // NCode.Jose.EdDsa doesn't reference NCode.Jose, so it keeps its own copy of the helper that NCode.Jose's
    // projections share.
    private static void AddIfPresent(JsonObject jwk, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            jwk[name] = value;
        }
    }
}
