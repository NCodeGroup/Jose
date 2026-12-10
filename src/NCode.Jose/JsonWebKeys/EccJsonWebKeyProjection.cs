// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.Json;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.KeyTypes;
using NCode.Jwk;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// The built-in <see cref="IJsonWebKeyProjection"/> for <see cref="SecretKeyTypes.Ecc"/> keys. The curves it names
/// come from the injected <see cref="IEccCurveCatalog"/>.
/// </summary>
// See ADR-1068 and ADR-1592.
internal sealed class EccJsonWebKeyProjection(IEccCurveCatalog eccCurveCatalog)
    : AsymmetricJsonWebKeyProjection
{
    private IEccCurveCatalog EccCurveCatalog { get; } = eccCurveCatalog;

    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Ecc;

    /// <inheritdoc />
    public override JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Ec;

    /// <inheritdoc />
    protected override byte[] ReadSubjectPublicKeyInfo(JsonElement root)
    {
        if (!root.TryGetPropertyValue<string>(JsonWebKeyParameterNames.Curve, out var curveName))
            throw new ArgumentException("The supplied EC JWK is missing the 'crv' member.");

        if (
            string.IsNullOrEmpty(curveName)
            || !EccCurveCatalog.TryGetByName(curveName, out var specification)
        )
            throw new ArgumentException($"The elliptic curve '{curveName}' is not supported.");

        var x = GetRequiredBase64UrlMember(root, JsonWebKeyParameterNames.X);
        var y = GetRequiredBase64UrlMember(root, JsonWebKeyParameterNames.Y);

        // The point is checked against the curve's domain before the platform sees it, because platforms disagree on
        // how they report an off-curve point; see ADR-1068.
        var fieldSizeBytes = specification.Domain.FieldSizeBytes;
        if (x.Length != fieldSizeBytes || y.Length != fieldSizeBytes)
            throw new ArgumentException(
                $"The supplied EC JWK's 'x' and 'y' members must each be {fieldSizeBytes} bytes for the curve '{curveName}'."
            );

        if (!specification.Domain.ContainsPoint(x, y))
            throw new ArgumentException(
                $"The supplied EC JWK's point is not on the curve '{curveName}'."
            );

        var parameters = new ECParameters
        {
            Curve = specification.Curve,
            Q = new ECPoint { X = x, Y = y },
        };

        try
        {
            using var ecdsa = ECDsa.Create(parameters);
            return ecdsa.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException("The supplied EC JWK is malformed.", exception);
        }
    }

    /// <inheritdoc />
    protected override JsonObject? WritePublicKeyJwk(AsymmetricSecretKey secretKey)
    {
        if (secretKey is not EccSecretKey eccSecretKey)
            return null;

        using var ecdsa = eccSecretKey.ExportECDsa();
        var parameters = ecdsa.ExportParameters(includePrivateParameters: false);

        // The JWK 'crv' names the key's curve, matched by its OID, so two curves of one size are named apart; a key
        // whose curve the catalog does not hold has no name and is omitted (null) rather than guessed by its size.
        if (!EccCurveCatalog.TryGetByCurve(parameters.Curve, out var specification))
        {
            return null;
        }

        return new JsonObject
        {
            [JsonWebKeyParameterNames.KeyType] = JwkKeyType.Name,
            [JsonWebKeyParameterNames.Curve] = specification.CurveName,
            [JsonWebKeyParameterNames.X] = parameters.Q.X is { } x
                ? BinaryTextEncoding.EncodeToString(x, BinaryTextFormat.Base64UrlStrict)
                : throw new InvalidOperationException("The ECC key is missing its X coordinate."),
            [JsonWebKeyParameterNames.Y] = parameters.Q.Y is { } y
                ? BinaryTextEncoding.EncodeToString(y, BinaryTextFormat.Base64UrlStrict)
                : throw new InvalidOperationException("The ECC key is missing its Y coordinate."),
        };
    }
}
