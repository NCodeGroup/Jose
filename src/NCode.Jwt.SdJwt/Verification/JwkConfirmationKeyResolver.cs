// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using NCode.Jose;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.KeyTypes;
using NCode.Jwk;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// Resolves the holder key from the <c>jwk</c> member of a <c>cnf</c> claim (RFC 7800 §3.2) through the registered
/// JSON Web Key projections and secret key types, so every asymmetric key type the JOSE stack supports binds a
/// presentation. A key that carries private material, a symmetric key, or a key of an unregistered type resolves
/// nothing.
/// </summary>
/// <param name="secretKeyTypeCatalog">The registered secret key types.</param>
/// <param name="jsonWebKeyProjectionCatalog">The registered JSON Web Key projections.</param>
internal class JwkConfirmationKeyResolver(
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IJsonWebKeyProjectionCatalog jsonWebKeyProjectionCatalog
) : IConfirmationKeyResolver
{
    private ISecretKeyTypeCatalog SecretKeyTypeCatalog { get; } = secretKeyTypeCatalog;
    private IJsonWebKeyProjectionCatalog JsonWebKeyProjectionCatalog { get; } =
        jsonWebKeyProjectionCatalog;

    /// <inheritdoc />
    public string Member => JoseClaimNames.Header.Jwk;

    /// <inheritdoc />
    public ValueTask<SecretKey?> ResolveAsync(
        JsonElement confirmation,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (
            confirmation.ValueKind != JsonValueKind.Object
            || !confirmation.TryGetPropertyValue<JsonElement>(Member, out var jwkElement)
            || jwkElement.ValueKind != JsonValueKind.Object
        )
            return ValueTask.FromResult<SecretKey?>(null);

        JsonWebKey jwk;
        try
        {
            jwk = new JsonWebKey(jwkElement);
        }
        catch (ArgumentException)
        {
            return ValueTask.FromResult<SecretKey?>(null);
        }

        if (
            !JsonWebKeyProjectionCatalog.TryGetByJwkKeyType(jwk.KeyType, out var projection)
            || !SecretKeyTypeCatalog.TryGet(projection.KeyType, out var descriptor)
            || !descriptor.IsAsymmetric
        )
            return ValueTask.FromResult<SecretKey?>(null);

        var jwkKeyType = projection.JwkKeyType;

        // The key type's own private members count too, not only the standard private names: a holder key that
        // discloses its private half binds nothing.
        if (JsonWebKey.ContainsPrivateKeyMaterial(jwkElement, jwkKeyType))
            return ValueTask.FromResult<SecretKey?>(null);

        jwk = new JsonWebKey(jwkElement, jwkKeyType);

        try
        {
            var importParameters = projection.ReadPublicKey(jwkElement);
            var keyMetadata = new KeyMetadata { KeyId = jwk.KeyId };
            var secretKey = descriptor.ImportPublicKey(keyMetadata, importParameters);
            return ValueTask.FromResult<SecretKey?>(secretKey);
        }
        catch (Exception exception)
            when (exception
                    is ArgumentException
                        or FormatException
                        or JsonException
                        or NotSupportedException
                        or CryptographicException
            )
        {
            return ValueTask.FromResult<SecretKey?>(null);
        }
    }
}
