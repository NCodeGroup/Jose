// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.StatusLists;

/// <summary>
/// Provides the default implementation of <see cref="ICwtStatusListTokenService"/>: it issues over
/// <see cref="ICwtIssuer"/> and reads over <see cref="ICwtValidator"/>, so a list counts only when its token verifies
/// and its <c>sub</c> equals the URI.
/// </summary>
/// <param name="issuer">The <see cref="ICwtIssuer"/> that issues the token.</param>
/// <param name="validator">The <see cref="ICwtValidator"/> that validates the token.</param>
// See ADR-1648 decision 4, ADR-1650 and ADR-1651.
internal sealed class DefaultCwtStatusListTokenService(ICwtIssuer issuer, ICwtValidator validator)
    : ICwtStatusListTokenService
{
    /// <summary>
    /// Encodes the <c>status_list</c> claim: a map of the compressed <c>lst</c> and the <c>bits</c>, its keys in the
    /// order of the core deterministic encoding.
    /// </summary>
    /// <param name="statusList">The status list, which is compressed here.</param>
    /// <returns>The encoded map.</returns>
    private static byte[] EncodeStatusList(TokenStatusList statusList)
    {
        using var compressed = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        statusList.Compress(compressed);
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartMap(2);

        // See ADR-1409 decision 3: RFC 8949 §4.2.1 orders the keys by their encoded bytes, so "lst" (0x63...) comes
        // before "bits" (0x64...); draft 21 §4.3's example writes bits first and requires no order.
        writer.WriteTextString(StatusListMemberNames.Lst);
        writer.WriteByteString(compressed.WrittenSpan);
        writer.WriteTextString(StatusListMemberNames.Bits);
        writer.WriteUInt32((uint)statusList.Bits);
        writer.WriteEndMap();
        return writer.Encode();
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

    /// <summary>
    /// Gets the <see cref="ICwtIssuer"/> that issues the token.
    /// </summary>
    private ICwtIssuer Issuer { get; } = issuer;

    /// <summary>
    /// Gets the <see cref="ICwtValidator"/> that validates the token.
    /// </summary>
    private ICwtValidator Validator { get; } = validator;

    /// <inheritdoc />
    public async ValueTask<byte[]> IssueAsync(
        CwtStatusListTokenParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);

        if (string.IsNullOrEmpty(parameters.Issuer))
        {
            throw new ArgumentException("The issuer is null or empty.", nameof(parameters));
        }

        if (string.IsNullOrEmpty(parameters.Uri))
        {
            throw new ArgumentException("The URI is null or empty.", nameof(parameters));
        }

        ArgumentNullException.ThrowIfNull(parameters.StatusList);

        if (
            parameters.TimeToLive is { } timeToLive
            && !StatusListToken.IsValidTimeToLive(timeToLive)
        )
        {
            throw new ArgumentOutOfRangeException(
                nameof(parameters),
                timeToLive,
                "The time to live must be a positive, whole number of seconds."
            );
        }

        var encodedStatusList = EncodeStatusList(parameters.StatusList);
        var claimCount = parameters.TimeToLive is null ? 1 : 2;
        var additionalClaims = new Dictionary<CoseLabel, CoseValue>(claimCount)
        {
            [CwtClaimKeys.StatusList] = CoseValue.FromEncodedValue(encodedStatusList),
        };
        if (parameters.TimeToLive is { } ttl)
        {
            var seconds = (long)ttl.TotalSeconds;
            additionalClaims[CwtClaimKeys.TimeToLive] = CoseValue.FromInt64(seconds);
        }

        var issuanceParameters = new CwtIssuanceParameters
        {
            Credentials = parameters.Credentials,
            Issuer = parameters.Issuer,
            Subject = parameters.Uri,
            IssuedAt = parameters.IssuedAt,
            ExpiresAt = parameters.ExpiresAt,
            TokenType = StatusListToken.CwtMediaType,
            AdditionalClaims = additionalClaims,
        };

        return await Issuer.IssueAsync(issuanceParameters, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<StatusListToken> ReadAsync(
        ReadOnlyMemory<byte> token,
        string uri,
        CwtValidationParameters parameters,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    )
    {
        if (token.IsEmpty)
        {
            throw new ArgumentException("The token is empty.", nameof(token));
        }

        ArgumentException.ThrowIfNullOrEmpty(uri);
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxDecompressedSizeBytes, 1);

        if (
            !string.Equals(
                parameters.TokenType,
                StatusListToken.CwtMediaType,
                StringComparison.Ordinal
            )
        )
        {
            throw new ArgumentException(
                $"The TokenType of the parameters of a status list token must be '{StatusListToken.CwtMediaType}'.",
                nameof(parameters)
            );
        }

        var result = await Validator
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
}
