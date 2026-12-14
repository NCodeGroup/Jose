// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Cwt.StatusLists;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Validation;

/// <summary>
/// Checks the status of a CWT whose own rules have passed (draft-ietf-oauth-status-list-21 §8.3) under a
/// <see cref="CwtTokenStatusCheck"/>.
/// </summary>
// See ADR-1651 decisions 4 and 6 and ADR-1666.
internal static class CwtTokenStatusChecker
{
    /// <summary>
    /// Checks the status of a token: reads its <c>status_list</c> reference, gets the status list token from the
    /// resolver of <paramref name="check"/>, reads it and accepts the token only when its status is one the check
    /// accepts.
    /// </summary>
    /// <param name="validator">The validator that validates the status list token.</param>
    /// <param name="claims">The claims of the token, whose own rules have passed.</param>
    /// <param name="check">The check to apply.</param>
    /// <param name="cancellationToken">A token that cancels the check.</param>
    /// <returns>The result that refuses the token, or <see langword="null"/> when its status is accepted.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled.</exception>
    public static async ValueTask<CwtValidationResult?> CheckAsync(
        ICwtValidator validator,
        CwtClaimsSet claims,
        CwtTokenStatusCheck check,
        CancellationToken cancellationToken
    )
    {
        if (ReadReference(claims) is not { } reference)
        {
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidStatusReference,
                "The token has no valid 'status_list' reference with an 'idx' and a 'uri'."
            );
        }

        // See ADR-1651 decisions 1, 6 and 7: a resolver answers or throws, and whatever it throws, other than for the
        // caller's cancellation, fails the token closed as an outage. The exception stays the cause, so a fault in the
        // resolver is reported with it, never hidden.
        ReadOnlyMemory<byte> answer;
        try
        {
            answer = await check
                .Resolver.ResolveAsync(
                    reference.Uri,
                    StatusListToken.CwtMediaType,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.StatusListUnavailable,
                "The resolver could not answer, so the token's status was not checked.",
                exception
            );
        }

        if (answer.IsEmpty)
        {
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.StatusListUnavailable,
                "The resolver answered an empty status list token, so the token's status was not checked."
            );
        }

        StatusListToken statusListToken;
        try
        {
            statusListToken = await CwtStatusListTokenReader
                .ReadAsync(
                    validator,
                    answer,
                    reference.Uri,
                    check.StatusListTokenParameters,
                    check.MaxDecompressedSizeBytes,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (StatusListException exception)
        {
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.StatusListRejected,
                "The status list token could not be read, so the token's status was not checked.",
                exception
            );
        }

        byte status;
        try
        {
            status = statusListToken.StatusList.GetStatus(reference.Index);
        }
        catch (StatusListException exception)
        {
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.StatusIndexOutOfRange,
                "The token's status index is past the end of its status list.",
                exception
            );
        }

        if (check.AcceptedStatuses.Contains(status))
            return null;

        var failureCode = status switch
        {
            TokenStatuses.Invalid => CwtValidationFailureCodes.TokenRevoked,
            TokenStatuses.Suspended => CwtValidationFailureCodes.TokenSuspended,
            _ => CwtValidationFailureCodes.TokenStatusRefused,
        };
        var failureReason = $"The status of the token is 0x{status:X2}.";
        return CwtValidationResult.Fail(failureCode, failureReason);
    }

    /// <summary>
    /// Reads the <c>status_list</c> reference of a token's <c>status</c> claim (draft-ietf-oauth-status-list-21 §6.3).
    /// </summary>
    /// <param name="claims">The claims of the token.</param>
    /// <returns>The reference, or <see langword="null"/> when the token has no <c>status</c> claim, or its claim is not
    /// a map of text keys whose <c>status_list</c> holds an <c>idx</c> that fits 64 bits and a non-empty
    /// <c>uri</c>.</returns>
    private static StatusListReference? ReadReference(CwtClaimsSet claims)
    {
        if (!claims.Claims.TryGetValue(CwtClaimKeys.Status, out var status))
            return null;

        try
        {
            var reader = new CborReader(status.EncodedValue, CborConformanceMode.Strict);
            StatusListReference? reference = null;
            reader.ReadStartMap();
            while (reader.PeekState() != CborReaderState.EndMap)
            {
                var name = reader.ReadTextString();
                if (
                    !string.Equals(name, StatusListMemberNames.StatusList, StringComparison.Ordinal)
                )
                {
                    reader.SkipValue();
                    continue;
                }

                reference = ReadStatusList(reader);
                if (reference is null)
                    return null;
            }

            reader.ReadEndMap();
            return reference;
        }
        catch (Exception exception)
            when (exception
                    is CborContentException
                        or InvalidOperationException
                        or OverflowException
            )
        {
            return null;
        }
    }

    /// <summary>
    /// Reads the <c>status_list</c> map of a reference: an unsigned <c>idx</c> and a text <c>uri</c>, and any other
    /// member, which is skipped.
    /// </summary>
    /// <param name="reader">The reader, positioned at the map.</param>
    /// <returns>The reference, or <see langword="null"/> when the <c>idx</c> or the <c>uri</c> is missing or of another
    /// type, or the <c>uri</c> is empty.</returns>
    /// <exception cref="CborContentException">The map is not well-formed CBOR.</exception>
    /// <exception cref="InvalidOperationException">A member name is not text.</exception>
    /// <exception cref="OverflowException">The <c>idx</c> does not fit 64 bits.</exception>
    private static StatusListReference? ReadStatusList(CborReader reader)
    {
        long? index = null;
        string? uri = null;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            var name = reader.ReadTextString();
            var state = reader.PeekState();
            switch (name)
            {
                case StatusListMemberNames.Idx when state == CborReaderState.UnsignedInteger:
                    index = reader.ReadInt64();
                    break;
                case StatusListMemberNames.Uri when state == CborReaderState.TextString:
                    uri = reader.ReadTextString();
                    break;
                case StatusListMemberNames.Idx or StatusListMemberNames.Uri:
                    return null;
                default:
                    reader.SkipValue();
                    break;
            }
        }

        reader.ReadEndMap();
        if (index is not { } indexValue || uri is not { Length: > 0 } uriValue)
            return null;

        return new StatusListReference(indexValue, uriValue);
    }
}
