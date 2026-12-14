// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Json;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Reads the <c>status_list</c> and <c>ttl</c> claims of a JWT status list token
/// (draft-ietf-oauth-status-list-21 §4.2 and §5.1): the one place their rules are applied, so validation and the read
/// accept the same tokens.
/// </summary>
// See ADR-1650 and ADR-1563.
internal static class JwtStatusListClaims
{
    /// <summary>
    /// The reason a <c>ttl</c> claim that <see cref="TryReadTimeToLive"/> refuses gives.
    /// </summary>
    internal const string InvalidTimeToLiveReason =
        "The 'ttl' claim is not a positive whole number of seconds.";

    /// <summary>
    /// Reads the <c>bits</c> and <c>lst</c> members of a <c>status_list</c> claim.
    /// </summary>
    /// <param name="statusList">The <c>status_list</c> claim, a JSON object.</param>
    /// <param name="bits">When this method returns <see langword="true"/>, the number of bits of each status.</param>
    /// <param name="lst">When this method returns <see langword="true"/>, the base64url text of the compressed
    /// list.</param>
    /// <param name="failureReason">When this method returns <see langword="false"/>, why the claim is refused.</param>
    /// <returns><see langword="true"/> when <c>bits</c> is a whole number that a status list supports and
    /// <c>lst</c> is a strict base64url string; otherwise, <see langword="false"/>.</returns>
    public static bool TryReadStatusList(
        JsonElement statusList,
        out int bits,
        [NotNullWhen(true)] out string? lst,
        [NotNullWhen(false)] out string? failureReason
    )
    {
        lst = null;
        if (
            !statusList.TryGetPropertyWholeInt32(StatusListMemberNames.Bits, out bits)
            || !TokenStatusList.IsSupportedBits(bits)
        )
        {
            failureReason = "The 'bits' member of the 'status_list' claim is not 1, 2, 4 or 8.";
            return false;
        }

        if (
            !statusList.TryGetProperty(StatusListMemberNames.Lst, out var lstElement)
            || lstElement.ValueKind != JsonValueKind.String
            || lstElement.GetString() is not { } lstValue
            || !BinaryTextEncoding.IsValid(lstValue, BinaryTextFormat.Base64UrlStrict)
        )
        {
            failureReason =
                "The 'lst' member of the 'status_list' claim is not a base64url string.";
            return false;
        }

        lst = lstValue;
        failureReason = null;
        return true;
    }

    /// <summary>
    /// Reads the <c>ttl</c> claim of a status list token.
    /// </summary>
    /// <param name="payload">The payload of the status list token.</param>
    /// <param name="timeToLive">When this method returns <see langword="true"/>, the time to live, or
    /// <see langword="null"/> when the payload has no <c>ttl</c> claim.</param>
    /// <returns><see langword="true"/> when the payload has no <c>ttl</c> claim, or its <c>ttl</c> is a positive whole
    /// number of seconds that a <see cref="TimeSpan"/> holds; otherwise, <see langword="false"/>.</returns>
    public static bool TryReadTimeToLive(JsonElement payload, out TimeSpan? timeToLive)
    {
        timeToLive = null;
        if (!payload.TryGetProperty(JoseClaimNames.Payload.Ttl, out var ttl))
            return true;

        if (
            !ttl.TryGetWholeInt64(out var seconds)
            || !StatusListToken.TryGetTimeToLive(seconds, out var value)
        )
        {
            return false;
        }

        timeToLive = value;
        return true;
    }
}
