// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;

namespace NCode.Jwt.AspNetCore.Authentication;

// RFC 7800 §3.1 and RFC 9449 §6.1; see ADR-1632 decision 3.
/// <summary>
/// Reads the JWK thumbprint a token is bound to from the <c>jkt</c> member of its <c>cnf</c> claim.
/// </summary>
internal static class ConfirmationReader
{
    /// <summary>
    /// The name of the member of the <c>cnf</c> claim that holds the JWK thumbprint.
    /// </summary>
    private const string JwkThumbprintName = "jkt";

    /// <summary>
    /// Reads the JWK thumbprint a token is bound to from the <c>jkt</c> member of its <c>cnf</c> claim.
    /// </summary>
    /// <param name="payload">The payload of the token.</param>
    /// <returns>
    /// The thumbprint, or <see langword="null"/> when the <c>cnf</c> claim holds no string <c>jkt</c>.
    /// </returns>
    public static string? ReadJwkThumbprint(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (!payload.TryGetProperty(JoseClaimNames.Payload.Cnf, out var confirmation))
        {
            return null;
        }

        if (confirmation.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (!confirmation.TryGetProperty(JwkThumbprintName, out var thumbprint))
        {
            return null;
        }

        return thumbprint.ValueKind == JsonValueKind.String ? thumbprint.GetString() : null;
    }
}
