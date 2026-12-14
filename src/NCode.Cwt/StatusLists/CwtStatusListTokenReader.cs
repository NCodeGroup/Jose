// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Cose;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.StatusLists;

/// <summary>
/// Reads a CWT status list token (draft-ietf-oauth-status-list-21 §5.2) through a validator: the one read that
/// <see cref="DefaultCwtStatusListTokenService"/> and the token status check of the CWT validator share.
/// </summary>
// See ADR-1650, ADR-1651 decision 3 and ADR-1666 decision 3: it takes the validator as an argument, since the CWT
// validator reads lists through it.
internal static class CwtStatusListTokenReader
{
    /// <summary>
    /// Reads a CWT status list token: validates it under <paramref name="parameters"/>, requires its <c>sub</c> to equal
    /// <paramref name="uri"/> by ordinal comparison, and only then decompresses its list within
    /// <paramref name="maxDecompressedSizeBytes"/>.
    /// </summary>
    /// <param name="validator">The validator that validates the token.</param>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="uri">The URI the referencing token names: the token's <c>sub</c> claim must equal it.</param>
    /// <param name="parameters">What the validator accepts, with <c>TokenType</c> set to
    /// <c>application/statuslist+cwt</c>.</param>
    /// <param name="maxDecompressedSizeBytes">The most bytes the list may hold after decompression.</param>
    /// <param name="cancellationToken">A token that cancels the read.</param>
    /// <returns>The status list token that was read.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled.</exception>
    /// <exception cref="StatusListException">The token could not be read; its
    /// <see cref="StatusListException.FailureCode"/> names why.</exception>
    public static async ValueTask<StatusListToken> ReadAsync(
        ICwtValidator validator,
        ReadOnlyMemory<byte> token,
        string uri,
        CwtValidationParameters parameters,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    )
    {
        var result = await validator
            .ValidateAsync(token, parameters, cancellationToken)
            .ConfigureAwait(false);
        if (!result.IsValid)
        {
            // A canceled validation is the caller's cancellation, not a rejected token.
            cancellationToken.ThrowIfCancellationRequested();

            throw new StatusListException(result.FailureReason)
            {
                FailureCode = result.FailureCode,
            };
        }

        var claims = result.Claims;

        // See ADR-1651 decision 3: the sub is compared ordinally, with no normalization.
        if (
            claims.Subject is not { } subject
            || !string.Equals(subject, uri, StringComparison.Ordinal)
        )
        {
            throw new StatusListException(
                "The 'sub' claim of the status list token is not the URI of the status list."
            )
            {
                FailureCode = CwtValidationFailureCodes.InvalidSubject,
            };
        }

        if (claims.Issuer is not { } issuer)
        {
            throw new StatusListException("The status list token has no 'iss' claim.")
            {
                FailureCode = CwtValidationFailureCodes.MissingClaim,
            };
        }

        if (claims.IssuedAt is not { } issuedAt)
        {
            throw new StatusListException("The status list token has no 'iat' claim.")
            {
                FailureCode = CwtValidationFailureCodes.InvalidLifetime,
            };
        }

        if (!claims.Claims.TryGetValue(CwtClaimKeys.StatusList, out var statusListClaim))
        {
            throw new StatusListException("The status list token has no 'status_list' claim.")
            {
                FailureCode = CwtValidationFailureCodes.MissingClaim,
            };
        }

        var timeToLive = ReadTimeToLive(claims);
        var statusList = DecodeStatusList(statusListClaim, maxDecompressedSizeBytes);

        return new StatusListToken
        {
            Issuer = issuer,
            Subject = subject,
            IssuedAt = issuedAt,
            ExpiresAt = claims.ExpiresAt,
            TimeToLive = timeToLive,
            StatusList = statusList,
        };
    }

    /// <summary>
    /// Reads the <c>ttl</c> claim of the status list token.
    /// </summary>
    /// <param name="claims">The claims of the token.</param>
    /// <returns>The time to live, or <see langword="null"/> when the token has no <c>ttl</c> claim.</returns>
    /// <exception cref="StatusListException">The claim is not a positive whole number of seconds that a
    /// <see cref="TimeSpan"/> can hold.</exception>
    private static TimeSpan? ReadTimeToLive(CwtClaimsSet claims)
    {
        if (!claims.Claims.TryGetValue(CwtClaimKeys.TimeToLive, out var ttl))
            return null;

        if (
            !ttl.TryGetInt64(out var seconds)
            || !StatusListToken.TryGetTimeToLive(seconds, out var timeToLive)
        )
        {
            throw new StatusListException("The 'ttl' claim of the status list token is not valid.")
            {
                FailureCode = CwtValidationFailureCodes.InvalidClaim,
            };
        }

        return timeToLive;
    }

    /// <summary>
    /// Reads and decompresses the <c>status_list</c> claim of the status list token.
    /// </summary>
    /// <param name="claim">The claim's value.</param>
    /// <param name="maxDecompressedSizeBytes">The most bytes the list may hold after decompression.</param>
    /// <returns>The status list.</returns>
    /// <exception cref="StatusListException">The claim is not a map of text keys with an integer <c>bits</c> and a
    /// byte-string <c>lst</c>, or its list is invalid or too large.</exception>
    private static TokenStatusList DecodeStatusList(CoseValue claim, int maxDecompressedSizeBytes)
    {
        int? bits = null;
        ReadOnlyMemory<byte>? compressed = null;

        try
        {
            var reader = new CborReader(claim.EncodedValue, CborConformanceMode.Strict);
            reader.ReadStartMap();
            while (reader.PeekState() != CborReaderState.EndMap)
            {
                if (reader.PeekState() != CborReaderState.TextString)
                {
                    throw new InvalidOperationException(
                        "A member name of the status list is not text."
                    );
                }

                var name = reader.ReadTextString();
                switch (name)
                {
                    case StatusListMemberNames.Bits:
                        bits = reader.ReadInt32();
                        break;
                    case StatusListMemberNames.Lst:
                        // A slice of the claim's own bytes: no copy. CborGuard has refused an indefinite length in any
                        // claim.
                        compressed = reader.ReadDefiniteLengthByteString();
                        break;
                    default:
                        reader.SkipValue();
                        break;
                }
            }

            reader.ReadEndMap();
            if (reader.BytesRemaining != 0)
            {
                throw new InvalidOperationException("The status list has trailing data.");
            }
        }
        catch (Exception exception)
            when (exception
                    is CborContentException
                        or InvalidOperationException
                        or OverflowException
            )
        {
            throw new StatusListException(
                "The 'status_list' claim is not a valid status list.",
                exception
            )
            {
                FailureCode = CwtValidationFailureCodes.InvalidStatusList,
            };
        }

        if (bits is not { } bitsValue || compressed is not { } compressedValue)
        {
            throw new StatusListException(
                "The 'status_list' claim has no 'bits' or no 'lst' member."
            )
            {
                FailureCode = CwtValidationFailureCodes.InvalidStatusList,
            };
        }

        return TokenStatusList.Decompress(
            bitsValue,
            compressedValue.Span,
            maxDecompressedSizeBytes
        );
    }
}
