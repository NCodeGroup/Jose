// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;

namespace NCode.Jwt.Claims;

/// <summary>
/// Provides lenient readers of the <c>aud</c>, <c>scope</c> and <c>cnf</c> claims of a JWT payload
/// <see cref="JsonElement"/>, which never throw for a claim of another type.
/// </summary>
/// <seealso href="/guides/issue-and-validate-access-tokens/"/>
// See ADR-1716.
[PublicAPI]
public static class JwtPayloadExtensions
{
    /// <summary>The name of the <c>cnf</c> member that holds the JWK SHA-256 thumbprint (<c>RFC 9449</c> §6.1).</summary>
    private const string JwkThumbprintName = "jkt";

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
                var span = value.AsSpan();
                List<string>? scopes = null;
                foreach (var range in span.Split(' '))
                {
                    var part = span[range];
                    if (part.IsEmpty)
                        continue;

                    var text = part.ToString();
                    (scopes ??= []).Add(text);
                }

                return scopes ?? [];
            }

            return ReadStrings(scope);
        }

        /// <summary>
        /// Gets the JWK SHA-256 thumbprint that the payload's <c>cnf</c> claim binds the token to, its <c>jkt</c>
        /// member (<c>RFC 9449</c> §6.1). Read it from a validated payload: the value is untrusted until the token's
        /// signature is verified.
        /// </summary>
        /// <returns>
        /// The <c>jkt</c> string, or <see langword="null"/> when the payload is not a JSON object, has no <c>cnf</c>
        /// object or its <c>jkt</c> is missing or not a string.
        /// </returns>
        public string? GetConfirmationJwkThumbprint()
        {
            if (
                !TryGetClaim(payload, JoseClaimNames.Payload.Cnf, out var confirmation)
                || confirmation.ValueKind != JsonValueKind.Object
                || !confirmation.TryGetProperty(JwkThumbprintName, out var thumbprint)
                || thumbprint.ValueKind != JsonValueKind.String
            )
            {
                return null;
            }

            return thumbprint.GetString();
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

        List<string>? values = null;
        foreach (var item in claim.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } value)
            {
                var capacity = claim.GetArrayLength();
                values ??= new List<string>(capacity);
                values.Add(value);
            }
        }

        return values ?? [];
    }
}
