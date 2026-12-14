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
/// comparing its <c>sub</c> claim with the URI, and only then decompressing its list.
/// </summary>
/// <param name="validator">The <see cref="IJwtValidator"/> that validates the status list token.</param>
// See ADR-1650 and ADR-1651 decision 3.
internal sealed class DefaultJwtStatusListTokenReader(IJwtValidator validator)
    : IJwtStatusListTokenReader
{
    /// <summary>
    /// Reads a NumericDate claim of the status list token that may be absent.
    /// </summary>
    /// <param name="payload">The payload of the status list token.</param>
    /// <param name="claimName">The name of the claim.</param>
    /// <returns>The instant, or <see langword="null"/> when the token has no such claim.</returns>
    /// <exception cref="StatusListException">The claim is present but isn't a NumericDate.</exception>
    // See ADR-1650 decision 6: a present claim that isn't a NumericDate fails closed.
    private static DateTimeOffset? ReadOptionalNumericDate(JsonElement payload, string claimName)
    {
        if (!payload.TryGetProperty(claimName, out var element))
            return null;

        if (element.TryGetNumericDate(out var instant))
            return instant;

        throw new StatusListException(
            $"The '{claimName}' claim of the status list token is not a valid NumericDate."
        )
        {
            FailureCode = JwtValidationFailureCodes.InvalidLifetime,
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
        if (!JwtStatusListClaims.TryReadTimeToLive(payload, out var timeToLive))
        {
            throw new StatusListException(JwtStatusListClaims.InvalidTimeToLiveReason)
            {
                FailureCode = JwtValidationFailureCodes.InvalidClaim,
            };
        }

        return timeToLive;
    }

    /// <summary>
    /// Determines whether the parameters hold a <see cref="StatusListTokenRequirement"/>, the mark that the status
    /// list token profile was applied.
    /// </summary>
    /// <param name="parameters">The parameters whose requirements are searched.</param>
    /// <returns><see langword="true"/> when a requirement is a <see cref="StatusListTokenRequirement"/>; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool HasStatusListProfile(JwtValidationParameters parameters)
    {
        foreach (var requirement in parameters.Requirements)
        {
            if (requirement is StatusListTokenRequirement)
                return true;
        }

        return false;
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
            !JwtStatusListClaims.TryReadStatusList(
                statusList,
                out var bits,
                out var lst,
                out var failureReason
            )
        )
        {
            throw new StatusListException(failureReason)
            {
                FailureCode = JwtValidationFailureCodes.InvalidStatusList,
            };
        }

        // A status list holds no secret, so its buffer isn't sensitive.
        using var lease = BinaryTextEncoding.RentDecoded(
            lst,
            BinaryTextFormat.Base64UrlStrict,
            isSensitive: false,
            out Span<byte> compressed
        );
        return TokenStatusList.Decompress(bits, compressed, maxDecompressedSizeBytes);
    }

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

        if (!HasStatusListProfile(parameters))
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

        var issuedAt = ReadOptionalNumericDate(payload, JoseClaimNames.Payload.Iat);
        if (issuedAt is not { } issuedAtValue)
        {
            throw new StatusListException("The status list token has no 'iat' claim.")
            {
                FailureCode = JwtValidationFailureCodes.InvalidLifetime,
            };
        }

        var expiresAt = ReadOptionalNumericDate(payload, JoseClaimNames.Payload.Exp);

        var timeToLive = ReadTimeToLive(payload);
        var statusList = ReadStatusList(payload, maxDecompressedSizeBytes);

        return new StatusListToken
        {
            Issuer = issuer,
            Subject = subject,
            IssuedAt = issuedAtValue,
            ExpiresAt = expiresAt,
            TimeToLive = timeToLive,
            StatusList = statusList,
        };
    }
}
