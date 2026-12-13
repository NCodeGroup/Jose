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
        /// token names none, every key. A token whose <c>kid</c> is not a non-empty string fails the validation, and a
        /// source that cannot answer fails it with the source's failure code.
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

    /// <summary>
    /// Resolves the keys that verify a token from a source, and keeps the ones the token names.
    /// </summary>
    /// <param name="source">The source that provides the keys.</param>
    /// <param name="token">The token to resolve the keys for.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The keys whose <c>kid</c> is the token's, or every key when the token names none.</returns>
    /// <exception cref="JwtValidationException">The source could not answer.</exception>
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

        List<SecretKey>? named = null;
        foreach (var key in keys)
        {
            if (string.Equals(key.Metadata.KeyId, keyId, StringComparison.Ordinal))
            {
                named ??= [];
                named.Add(key);
            }
        }

        return named ?? (IEnumerable<SecretKey>)[];
    }

    /// <summary>
    /// Reads the <c>kid</c> of a token's header.
    /// </summary>
    /// <param name="token">The token to read.</param>
    /// <returns>The key identifier, or <see langword="null"/> when the header has no <c>kid</c>.</returns>
    /// <exception cref="JwtValidationException">
    /// The header is not a JSON object, or its <c>kid</c> is not a non-empty string.
    /// </exception>
    private static string? ReadKeyId(JoseToken token)
    {
        var header = token.Header;
        if (header.ValueKind != JsonValueKind.Object)
        {
            throw new JwtValidationException("The token's header is not a JSON object.");
        }

        if (!header.TryGetProperty(JoseClaimNames.Header.Kid, out var element))
        {
            return null;
        }

        // A kid that is present but malformed fails closed, never read as a token that names no key.
        var keyId = element.ValueKind == JsonValueKind.String ? element.GetString() : null;
        if (string.IsNullOrEmpty(keyId))
        {
            throw new JwtValidationException(
                "The token's 'kid' header parameter is not a non-empty string."
            );
        }

        return keyId;
    }
}
