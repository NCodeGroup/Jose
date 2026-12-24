// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;

namespace NCode.Jwt.Claims;

/// <summary>
/// Provides lenient readers of the <c>aud</c> and <c>scope</c> claims of a JWT payload <see cref="JsonElement"/>, which
/// read each claim as a string or an array of strings and never throw for a claim of another type.
/// </summary>
[PublicAPI]
public static class JwtPayloadExtensions
{
    /// <param name="payload">The JWT payload, a JSON object.</param>
    extension(JsonElement payload)
    {
        /// <summary>
        /// Gets the audiences of the payload's <c>aud</c> claim (<c>RFC 7519</c> §4.1.3), a string or an array of
        /// strings.
        /// </summary>
        /// <returns>
        /// The non-empty audiences in the order the claim holds them: one for a string, each string of an array,
        /// skipping its other values, and an empty list when the payload is not a JSON object, has no <c>aud</c> claim
        /// or holds one of another type.
        /// </returns>
        public IReadOnlyList<string> GetAudiences()
        {
            if (!TryGetClaim(payload, JoseClaimNames.Payload.Aud, out var audience))
                return [];

            if (audience.ValueKind == JsonValueKind.String)
            {
                var value = audience.GetString();
                return string.IsNullOrEmpty(value) ? [] : [value];
            }

            return ReadStrings(audience);
        }

        /// <summary>
        /// Gets the scopes of the payload's <c>scope</c> claim: a string that separates them with spaces
        /// (<c>RFC 8693</c> §4.2), or an array of strings.
        /// </summary>
        /// <returns>
        /// The non-empty scopes in the order the claim holds them, and an empty list when the payload is not a JSON
        /// object, has no <c>scope</c> claim or holds one of another type. An array's values other than strings are
        /// skipped.
        /// </returns>
        public IReadOnlyList<string> GetScopes()
        {
            if (!TryGetClaim(payload, JoseClaimNames.Payload.Scope, out var scope))
                return [];

            if (scope.ValueKind == JsonValueKind.String)
            {
                var value = scope.GetString() ?? string.Empty;
                return value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            }

            return ReadStrings(scope);
        }
    }

    /// <summary>
    /// Gets a claim of a payload that is a JSON object.
    /// </summary>
    /// <param name="payload">The JWT payload.</param>
    /// <param name="claimName">The name of the claim.</param>
    /// <param name="claim">The claim when the method returns <c>true</c>.</param>
    /// <returns><c>true</c> when the payload is a JSON object that holds the claim.</returns>
    private static bool TryGetClaim(JsonElement payload, string claimName, out JsonElement claim)
    {
        if (payload.ValueKind == JsonValueKind.Object)
            return payload.TryGetProperty(claimName, out claim);

        claim = default;
        return false;
    }

    /// <summary>
    /// Reads the non-empty strings of a JSON array, in order, skipping its other values.
    /// </summary>
    /// <param name="claim">The claim value.</param>
    /// <returns>The strings, or an empty list when the claim is not a JSON array.</returns>
    private static List<string> ReadStrings(JsonElement claim)
    {
        if (claim.ValueKind != JsonValueKind.Array)
            return [];

        var values = new List<string>();
        foreach (var item in claim.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } value)
            {
                values.Add(value);
            }
        }

        return values;
    }
}
