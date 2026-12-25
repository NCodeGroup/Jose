// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose.Discovery.KeySets;
using NCode.Jwt;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <see cref="JwtValidationParameters"/> that resolve the validation keys from a remote
/// key set, or from the key set of the configured issuer a token names.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
// See ADR-1614, ADR-1618 and ADR-1619.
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

        /// <summary>
        /// Sets <see cref="JwtValidationParameters.ResolveValidationKeysAsync"/> to resolve the keys that verify a
        /// token from the <paramref name="sources"/> entry whose <see cref="IProviderMetadataSource.Issuer"/> is the
        /// token's <c>iss</c>, compared ordinally. A token whose <c>iss</c> is missing, is not a non-empty string or
        /// names no configured issuer fails the validation with <c>invalid_issuer</c> before any request, and a source
        /// that cannot answer fails it with the source's failure code. The keys are the ones whose <c>kid</c> is the
        /// token's and, when the token names none, every key.
        /// </summary>
        /// <param name="sources">The <see cref="IProviderMetadataSource"/> instances, one for each issuer.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentException">
        /// No source is given, a source is <see langword="null"/>, or two sources name the same issuer.
        /// </exception>
        public JwtValidationParameters UseProviderMetadataSources(
            params IEnumerable<IProviderMetadataSource> sources
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(sources);

            var byIssuer = new Dictionary<string, IProviderMetadataSource>(StringComparer.Ordinal);
            foreach (var source in sources)
            {
                if (source is null)
                {
                    throw new ArgumentException(
                        "A provider metadata source is null.",
                        nameof(sources)
                    );
                }

                if (!byIssuer.TryAdd(source.Issuer, source))
                {
                    throw new ArgumentException(
                        "Two provider metadata sources name the same issuer.",
                        nameof(sources)
                    );
                }
            }

            if (byIssuer.Count == 0)
            {
                throw new ArgumentException(
                    "No provider metadata source is given.",
                    nameof(sources)
                );
            }

            var issuers = byIssuer.ToFrozenDictionary(StringComparer.Ordinal);
            parameters.ResolveValidationKeysAsync = (token, _, _, cancellationToken) =>
                ResolveByIssuerAsync(issuers, token, cancellationToken);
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
    private static async ValueTask<IReadOnlyCollection<SecretKey>> ResolveAsync(
        IJsonWebKeySetSource source,
        JoseToken token,
        CancellationToken cancellationToken
    )
    {
        var keyId = ReadKeyId(token);

        IReadOnlyCollection<SecretKey> keys;
        try
        {
            keys = await source.GetKeysAsync(keyId, cancellationToken).ConfigureAwait(false);
        }
        catch (DiscoveryException exception)
        {
            throw CreateFailure(exception);
        }

        return SelectNamed(keys, keyId);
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

    /// <summary>
    /// Resolves the keys that verify a token from the source of the issuer the token names, and keeps the ones the
    /// token names.
    /// </summary>
    /// <param name="sources">The sources, by the issuer each one serves.</param>
    /// <param name="token">The token to resolve the keys for.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The keys whose <c>kid</c> is the token's, or every key when the token names none.</returns>
    /// <exception cref="JwtValidationException">
    /// The token names no configured issuer, or the source could not answer.
    /// </exception>
    private static async ValueTask<IReadOnlyCollection<SecretKey>> ResolveByIssuerAsync(
        FrozenDictionary<string, IProviderMetadataSource> sources,
        JoseToken token,
        CancellationToken cancellationToken
    )
    {
        // The issuer is read before the signature is verified, only to choose the source: no request is made for an
        // issuer that isn't configured, and the validator's own issuer requirement still checks the verified claim.
        var encoded = token.ToString();
        if (
            !UnverifiedJwt.TryReadIssuer(encoded, out var issuer)
            || !sources.TryGetValue(issuer, out var source)
        )
        {
            throw new JwtValidationException(
                "The token's 'iss' claim names no issuer a provider metadata source is configured for."
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidIssuer,
            };
        }

        var keyId = ReadKeyId(token);

        IReadOnlyCollection<SecretKey> keys;
        try
        {
            keys = await source.GetKeysAsync(keyId, cancellationToken).ConfigureAwait(false);
        }
        catch (DiscoveryException exception)
        {
            throw CreateFailure(exception);
        }

        return SelectNamed(keys, keyId);
    }

    /// <summary>
    /// Keeps the keys whose <c>kid</c> is the one a token names.
    /// </summary>
    /// <param name="keys">The keys a source provided.</param>
    /// <param name="keyId">The key identifier the token names, or <see langword="null"/> when it names none.</param>
    /// <returns>The keys whose <c>kid</c> is the token's, or every key when the token names none.</returns>
    private static IReadOnlyCollection<SecretKey> SelectNamed(
        IReadOnlyCollection<SecretKey> keys,
        string? keyId
    )
    {
        if (keyId is null)
        {
            return keys;
        }

        List<SecretKey>? named = null;
        foreach (var key in keys)
        {
            if (KeyIdMatch.IsMatch(key, keyId))
            {
                named ??= [];
                named.Add(key);
            }
        }

        return named ?? (IReadOnlyCollection<SecretKey>)[];
    }

    /// <summary>
    /// Creates the validation failure that passes a discovery failure's code and message through.
    /// </summary>
    /// <param name="exception">The discovery failure.</param>
    /// <returns>The <see cref="JwtValidationException"/> that carries the failure's code and message.</returns>
    private static JwtValidationException CreateFailure(DiscoveryException exception)
    {
        return new JwtValidationException(exception.Message, exception)
        {
            FailureCode = exception.FailureCode,
        };
    }
}
