// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <see cref="JwtValidationParameters"/> that resolve the validation keys from a remote
/// key set.
/// </summary>
// See ADR-1614 and ADR-1619.
[PublicAPI]
public static class JwtValidationParametersDiscoveryExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Sets <see cref="JwtValidationParameters.ResolveValidationKeysAsync"/> to resolve the keys that verify a
        /// token from the <paramref name="source"/>, which keeps the keys whose <c>kid</c> is the token's and, when the
        /// token names none, every key. A source that cannot answer fails the validation with the source's failure
        /// code.
        /// </summary>
        /// <param name="source">The <see cref="IJsonWebKeySetSource"/> that provides the keys.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        public JwtValidationParameters UseJsonWebKeySetSource(IJsonWebKeySetSource source)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(source);

            parameters.ResolveValidationKeysAsync = (token, _, _, cancellationToken) =>
                ResolveAsync(source, token, cancellationToken);
            return parameters;
        }
    }

    private static async ValueTask<IEnumerable<SecretKey>> ResolveAsync(
        IJsonWebKeySetSource source,
        JoseToken token,
        CancellationToken cancellationToken
    )
    {
        var keyId = ReadKeyId(token);

        IReadOnlyCollection<SecretKey> keys;
        try
        {
            keys = await source.GetKeysAsync(keyId, cancellationToken);
        }
        catch (DiscoveryException exception)
        {
            throw new JwtValidationException(exception.Message, exception)
            {
                FailureCode = exception.FailureCode,
            };
        }

        if (keyId is null)
        {
            return keys;
        }

        var named = new List<SecretKey>();
        foreach (var key in keys)
        {
            if (string.Equals(key.Metadata.KeyId, keyId, StringComparison.Ordinal))
            {
                named.Add(key);
            }
        }

        return named;
    }

    private static string? ReadKeyId(JoseToken token)
    {
        var header = token.Header;
        if (header.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (!header.TryGetProperty(JoseClaimNames.Header.Kid, out var element))
        {
            return null;
        }

        if (element.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var keyId = element.GetString();
        return string.IsNullOrEmpty(keyId) ? null : keyId;
    }
}
