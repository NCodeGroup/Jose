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
internal class DefaultCwtStatusListTokenService(ICwtIssuer issuer, ICwtValidator validator)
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

        return await CwtStatusListTokenReader
            .ReadAsync(
                Validator,
                token,
                uri,
                parameters,
                maxDecompressedSizeBytes,
                cancellationToken
            )
            .ConfigureAwait(false);
    }
}
