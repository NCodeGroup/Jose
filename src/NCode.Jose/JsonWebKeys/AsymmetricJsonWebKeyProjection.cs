// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.Json;
using NCode.Jwk;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Provides the export and read logic shared by the asymmetric (RSA / ECC) JSON Web Key projections: the public-only
/// read of a <c>JWK</c> into a <c>PUBLIC KEY</c> PEM or an <c>x5c</c> leaf certificate. The key-type-specific members
/// are delegated to the abstract hooks a concrete projection implements.
/// </summary>
// See ADR-1592.
internal abstract class AsymmetricJsonWebKeyProjection : IJsonWebKeyProjection
{
    /// <inheritdoc />
    public abstract string KeyType { get; }

    /// <inheritdoc />
    public abstract JsonWebKeyTypeDescriptor JwkKeyType { get; }

    /// <inheritdoc />
    public JsonWebKey? ExportPublicKey(SecretKey secretKey)
    {
        if (secretKey is not AsymmetricSecretKey asymmetricSecretKey)
            return null;

        var jwk = WritePublicKeyJwk(asymmetricSecretKey);
        if (jwk is null)
            return null;

        var metadata = asymmetricSecretKey.Metadata;
        JsonWebKeyProjectionSupport.AddIfPresent(
            jwk,
            JsonWebKeyParameterNames.KeyId,
            metadata.KeyId
        );
        JsonWebKeyProjectionSupport.AddIfPresent(
            jwk,
            JsonWebKeyParameterNames.PublicKeyUse,
            metadata.Use
        );
        JsonWebKeyProjectionSupport.AddIfPresent(
            jwk,
            JsonWebKeyParameterNames.Algorithm,
            metadata.Algorithm
        );
        JsonWebKeyProjectionSupport.AddCertificate(jwk, asymmetricSecretKey);

        return new JsonWebKey(jwk, JwkKeyType);
    }

    /// <inheritdoc />
    public SecretKeyImportParameters ReadPublicKey(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException(
                "The supplied JWK material is not a JSON object.",
                nameof(element)
            );

        element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.KeyType, out var kty);
        if (!string.Equals(kty, JwkKeyType.Name, StringComparison.Ordinal))
            throw new ArgumentException(
                $"The JWK key type '{kty}' does not match the expected '{JwkKeyType.Name}' for a "
                    + $"'{KeyType}' secret.",
                nameof(element)
            );

        // A JWK carrying any private or secret component is rejected: only public keys may be imported.
        if (JsonWebKey.ContainsPrivateKeyMaterial(element, JwkKeyType))
            throw new ArgumentException(
                "Importing private key material is not supported; supply a public JWK.",
                nameof(element)
            );

        var subjectPublicKeyInfo = ReadSubjectPublicKeyInfo(element);
        return JsonWebKeyProjectionSupport.CreateImportParameters(
            element,
            JwkKeyType,
            subjectPublicKeyInfo
        );
    }

    /// <summary>
    /// Decodes a required base64url <c>JWK</c> member, throwing <see cref="ArgumentException"/> when it is absent or
    /// malformed.
    /// </summary>
    protected static byte[] GetRequiredBase64UrlMember(JsonElement root, string memberName)
    {
        if (!root.TryGetPropertyValue<string>(memberName, out var value))
            throw new ArgumentException($"The supplied JWK is missing the '{memberName}' member.");

        try
        {
            return BinaryTextEncoding.DecodeToArray(value, BinaryTextFormat.Base64UrlStrict);
        }
        catch (FormatException exception)
        {
            throw new ArgumentException(
                $"The JWK '{memberName}' member is not valid base64url.",
                exception
            );
        }
    }

    /// <summary>
    /// Parses the key-type-specific public-key members of a validated <c>JWK</c> into <c>SubjectPublicKeyInfo</c>
    /// (SPKI) DER.
    /// </summary>
    protected abstract byte[] ReadSubjectPublicKeyInfo(JsonElement root);

    /// <summary>
    /// Writes the key-type-specific public <c>JSON Web Key</c> members (<c>kty</c> plus the public key material) for
    /// the specified key, or returns <c>null</c> when the key cannot be represented (for example an unsupported
    /// elliptic curve) or is not of this projection's key type. The common <c>kid</c>/<c>use</c>/<c>alg</c> members
    /// are added by the base.
    /// </summary>
    protected abstract JsonObject? WritePublicKeyJwk(AsymmetricSecretKey secretKey);
}
