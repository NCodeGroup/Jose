// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Json;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the readers of a validated security event token's (<c>RFC 8417</c>) values for <see cref="DecodedJwt"/>.
/// </summary>
// See ADR-1643 decision 7.
// Validation reads the events claim through TryGetSecurityEvents, so both accept the same tokens.
[PublicAPI]
public static class SecurityEventTokenClaimExtensions
{
    /// <summary>
    /// The name of the member that a subject identifier holds its format in (<c>RFC 9493</c> §3).
    /// </summary>
    internal const string SubjectIdentifierFormatMember = "format";

    /// <param name="decodedJwt">The <see cref="DecodedJwt"/> instance.</param>
    extension(DecodedJwt decodedJwt)
    {
        /// <summary>
        /// Reads the token's <c>events</c> claim (<c>RFC 8417</c> §2.2): a JSON object whose members are event type URIs,
        /// each named once, whose values are JSON objects.
        /// </summary>
        /// <param name="events">The events by type URI, in the order the claim holds them; empty when the method returns
        /// <see langword="false"/>.</param>
        /// <returns><see langword="true"/> when the claim is such an object, which may be empty; otherwise,
        /// <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is <see langword="null"/>.</exception>
        public bool TryGetSecurityEvents(out IReadOnlyDictionary<string, JsonElement> events)
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);

            events = FrozenDictionary<string, JsonElement>.Empty;
            if (
                !decodedJwt.Payload.TryGetProperty(JoseClaimNames.Payload.Events, out var claim)
                || claim.ValueKind != JsonValueKind.Object
            )
            {
                return false;
            }

            var read = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var member in claim.EnumerateObject())
            {
                // RFC 8417 §2.2 names each event once and makes each value a JSON object.
                if (
                    member.Name.Length == 0
                    || member.Value.ValueKind != JsonValueKind.Object
                    || !read.TryAdd(member.Name, member.Value)
                )
                {
                    return false;
                }
            }

            events = read;
            return true;
        }

        /// <summary>
        /// Reads one event of the token's <c>events</c> claim.
        /// </summary>
        /// <param name="eventType">The event type URI.</param>
        /// <param name="eventPayload">The event's JSON object when the method returns <see langword="true"/>.</param>
        /// <returns><see langword="true"/> when the <c>events</c> claim is well formed and holds the event; otherwise,
        /// <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="DecodedJwt"/> instance or <paramref name="eventType"/> is <see langword="null"/>.
        /// </exception>
        public bool TryGetSecurityEvent(string eventType, out JsonElement eventPayload)
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);
            ArgumentNullException.ThrowIfNull(eventType);

            eventPayload = default;
            return decodedJwt.TryGetSecurityEvents(out var events)
                && events.TryGetValue(eventType, out eventPayload);
        }

        /// <summary>
        /// Gets the token's <c>txn</c> claim, the transaction identifier (<c>RFC 8417</c> §2.2).
        /// </summary>
        /// <returns>The transaction identifier, or <see langword="null"/> when the token has no <c>txn</c> claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The <c>txn</c> claim is not a JSON string.</exception>
        public string? GetTransactionId()
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);

            if (!decodedJwt.Payload.TryGetProperty(JoseClaimNames.Payload.Txn, out var claim))
            {
                return null;
            }

            if (claim.ValueKind != JsonValueKind.String)
            {
                throw new InvalidOperationException("The 'txn' claim is not a JSON string.");
            }

            return claim.GetString();
        }

        /// <summary>
        /// Gets the token's <c>toe</c> claim, the time the event occurred (<c>RFC 8417</c> §2.2).
        /// </summary>
        /// <returns>The time of the event, or <see langword="null"/> when the token has no <c>toe</c> claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The <c>toe</c> claim is not a NumericDate.</exception>
        public DateTimeOffset? GetTimeOfEvent()
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);

            if (!decodedJwt.Payload.TryGetProperty(JoseClaimNames.Payload.Toe, out var claim))
            {
                return null;
            }

            if (!claim.TryGetNumericDate(out var instant))
            {
                throw new InvalidOperationException("The 'toe' claim is not a NumericDate.");
            }

            return instant;
        }

        /// <summary>
        /// Gets the token's <c>sub_id</c> claim, the subject identifier (<c>RFC 9493</c> §3).
        /// </summary>
        /// <returns>The subject identifier, a JSON object, or <see langword="null"/> when the token has no <c>sub_id</c>
        /// claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">
        /// The <c>sub_id</c> claim is not a JSON object with a non-empty string <c>format</c> member.
        /// </exception>
        public JsonElement? GetSubjectIdentifier()
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);

            if (!decodedJwt.Payload.TryGetProperty(JoseClaimNames.Payload.SubId, out var claim))
            {
                return null;
            }

            if (
                claim.ValueKind != JsonValueKind.Object
                || !claim.TryGetProperty(SubjectIdentifierFormatMember, out var format)
                || format.ValueKind != JsonValueKind.String
                || format.ValueEquals(string.Empty)
            )
            {
                throw new InvalidOperationException(
                    "The 'sub_id' claim is not a JSON object with a non-empty string 'format' member."
                );
            }

            return claim;
        }
    }
}
