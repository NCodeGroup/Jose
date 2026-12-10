// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// The built-in <see cref="IJsonWebKeyProjection"/> for <see cref="SecretKeyTypes.Rsa"/> keys.
/// </summary>
// See ADR-1592.
internal sealed class RsaJsonWebKeyProjection : AsymmetricJsonWebKeyProjection
{
    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Rsa;

    /// <inheritdoc />
    public override JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Rsa;

    /// <inheritdoc />
    protected override byte[] ReadSubjectPublicKeyInfo(JsonElement root)
    {
        var parameters = new RSAParameters
        {
            Modulus = GetRequiredBase64UrlMember(root, JsonWebKeyParameterNames.Modulus),
            Exponent = GetRequiredBase64UrlMember(root, JsonWebKeyParameterNames.Exponent),
        };

        try
        {
            using var rsa = RSA.Create(parameters);
            return rsa.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException("The supplied RSA JWK is malformed.", exception);
        }
    }

    /// <inheritdoc />
    protected override JsonObject? WritePublicKeyJwk(AsymmetricSecretKey secretKey)
    {
        if (secretKey is not RsaSecretKey rsaSecretKey)
            return null;

        using var rsa = rsaSecretKey.ExportRSA();
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var modulus = parameters.Modulus
            ?? throw new InvalidOperationException("The RSA key is missing its modulus.");
        var exponent = parameters.Exponent
            ?? throw new InvalidOperationException("The RSA key is missing its exponent.");
        return new JsonObject
        {
            [JsonWebKeyParameterNames.KeyType] = JwkKeyType.Name,
            [JsonWebKeyParameterNames.Modulus] = BinaryTextEncoding.EncodeToString(
                modulus,
                BinaryTextFormat.Base64UrlStrict
            ),
            [JsonWebKeyParameterNames.Exponent] = BinaryTextEncoding.EncodeToString(
                exponent,
                BinaryTextFormat.Base64UrlStrict
            ),
        };
    }
}
