// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Json;
using NCode.Jose.StatusLists;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Reads a JWT status list token by validating it with the <see cref="IJwtValidator"/> under the caller's parameters,
/// comparing its <c>sub</c> claim with the URI, and only then decompressing its list (ADR-1651 decision 3).
/// </summary>
/// <param name="validator">The <see cref="IJwtValidator"/> that validates the status list token.</param>
// See ADR-1650 and ADR-1651 decision 3.
internal sealed class DefaultJwtStatusListTokenReader(IJwtValidator validator)
    : IJwtStatusListTokenReader
{
    /// <summary>
    /// Gets the <see cref="IJwtValidator"/> that validates the status list token.
    /// </summary>
    private IJwtValidator Validator { get; } = validator;

    /// <inheritdoc />
    public async ValueTask<StatusListToken> ReadAsync(
        string token,
        string uri,
        JwtValidationParameters parameters,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentException.ThrowIfNullOrEmpty(uri);
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxDecompressedSizeBytes, 1);

        if (!parameters.Requirements.OfType<StatusListTokenRequirement>().Any())
        {
            throw new ArgumentException(
                "Apply ValidateStatusListToken to the parameters of the status list token.",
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

            throw new StatusListException(
                $"The status list token is not valid: {result.Exception.Message}",
                result.Exception
            )
            {
                FailureCode = result.FailureCode,
            };
        }

        var payload = result.DecodedJwt.Payload;

        // See ADR-1651 decision 3: the sub is compared ordinally, with no normalization.
        if (
            !payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Sub, out var subject)
            || !string.Equals(subject, uri, StringComparison.Ordinal)
        )
        {
            throw new StatusListException(
                "The 'sub' claim of the status list token is not the URI of the status list."
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidSubject,
            };
        }

        if (!payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Iss, out var issuer))
        {
            throw new StatusListException("The status list token has no 'iss' claim.")
            {
                FailureCode = JwtValidationFailureCodes.MissingRequiredClaim,
            };
        }

        if (!payload.TryGetPropertyNumericDate(JoseClaimNames.Payload.Iat, out var issuedAt))
        {
            throw new StatusListException("The status list token has no 'iat' claim.")
            {
                FailureCode = JwtValidationFailureCodes.InvalidLifetime,
            };
        }

        DateTimeOffset? expiresAt = null;
        if (payload.TryGetPropertyNumericDate(JoseClaimNames.Payload.Exp, out var expires))
        {
            expiresAt = expires;
        }

        var timeToLive = ReadTimeToLive(payload);
        var statusList = ReadStatusList(payload, maxDecompressedSizeBytes);

        return new StatusListToken
        {
            Issuer = issuer,
            Subject = subject,
            IssuedAt = issuedAt,
            ExpiresAt = expiresAt,
            TimeToLive = timeToLive,
            StatusList = statusList,
        };
    }

    /// <summary>
    /// Reads the <c>ttl</c> claim of the status list token.
    /// </summary>
    /// <param name="payload">The payload of the status list token.</param>
    /// <returns>The time to live, or <see langword="null"/> when the token has no <c>ttl</c> claim.</returns>
    /// <exception cref="StatusListException">The claim is not a whole number of seconds that a
    /// <see cref="TimeSpan"/> can hold.</exception>
    private static TimeSpan? ReadTimeToLive(JsonElement payload)
    {
        if (!payload.TryGetProperty(JoseClaimNames.Payload.Ttl, out var ttl))
            return null;

        var maxSeconds = (long)TimeSpan.MaxValue.TotalSeconds;
        if (
            ttl.ValueKind != JsonValueKind.Number
            || !ttl.TryGetInt64(out var seconds)
            || seconds <= 0
            || seconds > maxSeconds
        )
        {
            throw new StatusListException("The 'ttl' claim of the status list token is not valid.")
            {
                FailureCode = JwtValidationFailureCodes.InvalidClaim,
            };
        }

        return TimeSpan.FromSeconds(seconds);
    }

    /// <summary>
    /// Reads and decompresses the <c>status_list</c> claim of the status list token.
    /// </summary>
    /// <param name="payload">The payload of the status list token.</param>
    /// <param name="maxDecompressedSizeBytes">The most bytes the list may hold after decompression.</param>
    /// <returns>The status list.</returns>
    /// <exception cref="StatusListException">The claim is missing, or its <c>bits</c> or <c>lst</c> is not valid, or
    /// the list is too large.</exception>
    private static TokenStatusList ReadStatusList(JsonElement payload, int maxDecompressedSizeBytes)
    {
        if (
            !payload.TryGetProperty(JoseClaimNames.Payload.StatusList, out var statusList)
            || statusList.ValueKind != JsonValueKind.Object
        )
        {
            throw new StatusListException("The status list token has no 'status_list' claim.")
            {
                FailureCode = JwtValidationFailureCodes.MissingRequiredClaim,
            };
        }

        if (
            !statusList.TryGetProperty(StatusListMemberNames.Bits, out var bitsElement)
            || bitsElement.ValueKind != JsonValueKind.Number
            || !bitsElement.TryGetInt32(out var bits)
        )
        {
            throw new StatusListException(
                "The 'bits' member of the 'status_list' claim is not valid."
            )
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        if (
            !statusList.TryGetProperty(StatusListMemberNames.Lst, out var lstElement)
            || lstElement.ValueKind != JsonValueKind.String
            || lstElement.GetString() is not { } lst
            || !BinaryTextEncoding.IsValid(lst, BinaryTextFormat.Base64UrlStrict)
        )
        {
            throw new StatusListException(
                "The 'lst' member of the 'status_list' claim is not a base64url string."
            )
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        var compressed = BinaryTextEncoding.DecodeToArray(lst, BinaryTextFormat.Base64UrlStrict);
        return TokenStatusList.Decompress(bits, compressed, maxDecompressedSizeBytes);
    }
}
