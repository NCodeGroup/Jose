// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the readers of a validated JWT access token's (<c>RFC 9068</c>) values for <see cref="DecodedJwt"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-access-tokens/"/>
// See ADR-1643 decision 7.
[PublicAPI]
public static class AccessTokenClaimExtensions
{
    /// <param name="decodedJwt">The <see cref="DecodedJwt"/> instance.</param>
    extension(DecodedJwt decodedJwt)
    {
        /// <summary>
        /// Gets the scopes of the token's <c>scope</c> claim (<c>RFC 8693</c> §4.2), which separates them with spaces.
        /// </summary>
        /// <returns>
        /// The scopes in the order the claim holds them, or an empty list when the token has no <c>scope</c> claim.
        /// </returns>
        /// <exception cref="InvalidOperationException">The <c>scope</c> claim is not a JSON string.</exception>
        public IReadOnlyList<string> GetScopes()
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);

            if (!decodedJwt.Payload.TryGetProperty(JoseClaimNames.Payload.Scope, out var scope))
            {
                return [];
            }

            if (scope.ValueKind != JsonValueKind.String)
            {
                throw new InvalidOperationException("The 'scope' claim is not a JSON string.");
            }

            return SplitScopes(scope);

            static string[] SplitScopes(JsonElement scope) =>
                (scope.GetString() ?? string.Empty).Split(
                    ' ',
                    StringSplitOptions.RemoveEmptyEntries
                );
        }
    }
}
