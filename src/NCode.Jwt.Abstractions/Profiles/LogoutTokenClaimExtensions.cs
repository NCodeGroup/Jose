// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the readers of a validated logout token's (<c>OpenID Connect Back-Channel Logout 1.0</c>) values for
/// <see cref="DecodedJwt"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-security-event-tokens/"/>
// See ADR-1643 decision 7.
[PublicAPI]
public static class LogoutTokenClaimExtensions
{
    /// <param name="decodedJwt">The <see cref="DecodedJwt"/> instance.</param>
    extension(DecodedJwt decodedJwt)
    {
        /// <summary>
        /// Gets the token's <c>sid</c> claim, the identifier of the session to log out (<c>OpenID Connect Back-Channel
        /// Logout 1.0</c> §2.4).
        /// </summary>
        /// <returns>The session identifier, or <see langword="null"/> when the token has no <c>sid</c> claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The <c>sid</c> claim is not a JSON string.</exception>
        public string? GetSessionId()
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);

            if (!decodedJwt.Payload.TryGetProperty(JoseClaimNames.Payload.Sid, out var claim))
            {
                return null;
            }

            if (claim.ValueKind != JsonValueKind.String)
            {
                throw new InvalidOperationException("The 'sid' claim is not a JSON string.");
            }

            return claim.GetString();
        }
    }
}
