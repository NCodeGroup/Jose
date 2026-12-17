// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.Keys;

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
            Modulus = GetRequiredPositiveInteger(root, JsonWebKeyParameterNames.Modulus),
            Exponent = GetRequiredPositiveInteger(root, JsonWebKeyParameterNames.Exponent),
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

    /// <summary>
    /// Decodes a required base64url <c>JWK</c> member that holds an unsigned big-endian integer, throwing
    /// <see cref="ArgumentException"/> when it is absent or malformed or holds zero, such as an empty octet sequence.
    /// </summary>
    /// <param name="root">The JWK, a JSON object.</param>
    /// <param name="memberName">The name of the member, <c>n</c> or <c>e</c>.</param>
    /// <returns>The member's octets.</returns>
    // No RSA key has a modulus or an exponent of zero, and .NET's RSA import throws IndexOutOfRangeException rather
    // than CryptographicException for some such values, an empty one on Linux and a zero exponent on Windows, so they
    // are refused before the platform sees them, as the EC projection checks its point first. See ADR-1068 and
    // ADR-1692 decision 3.
    private static byte[] GetRequiredPositiveInteger(JsonElement root, string memberName)
    {
        var value = GetRequiredBase64UrlMember(root, memberName);
        if (!value.AsSpan().ContainsAnyExcept((byte)0))
            throw new ArgumentException(
                $"The supplied RSA JWK's '{memberName}' member must be a positive integer."
            );

        return value;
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
