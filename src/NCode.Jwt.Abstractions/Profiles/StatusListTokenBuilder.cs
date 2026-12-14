// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtEncodingParameters"/> of a JWT status list token
/// (draft-ietf-oauth-status-list-21 §5.1): a <c>typ</c> of <c>statuslist+jwt</c> with the <c>iss</c>, <c>sub</c>,
/// <c>iat</c>, <c>exp</c> and <c>status_list</c> claims, and a <c>ttl</c> claim when one is set. The list is compressed
/// when the builder is created, so <see cref="Build"/> is a snapshot of it.
/// </summary>
// See ADR-1643 decision 6 and ADR-1650 decision 6.
[PublicAPI]
public sealed class StatusListTokenBuilder
{
    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListTokenBuilder"/> class with the credentials and the claims
    /// that draft 21 §5.1 requires; this library always writes an <c>exp</c> claim.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the token.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the issuer of the status list.</param>
    /// <param name="uri">The value of the <c>sub</c> claim, the URI the list is served at.</param>
    /// <param name="statusList">The status list, which is compressed here: a later change to it is not written.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> claim, when the token is issued.</param>
    /// <param name="expires">The value of the <c>exp</c> claim, when the token expires.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> or <paramref name="statusList"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> or <paramref name="uri"/> is <see langword="null"/> or empty, or
    /// <paramref name="expires"/> is not later than <paramref name="issuedAt"/>.
    /// </exception>
    // See ADR-1650 decision 6.
    public StatusListTokenBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        string uri,
        TokenStatusList statusList,
        DateTimeOffset issuedAt,
        DateTimeOffset expires
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentException.ThrowIfNullOrEmpty(uri);
        ArgumentNullException.ThrowIfNull(statusList);

        if (expires <= issuedAt)
            throw new ArgumentException(
                "The token must expire after it is issued.",
                nameof(expires)
            );

        // A status list holds no secret, so its scratch writer isn't sensitive.
        using var compressedWriter = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        statusList.Compress(compressedWriter);

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        Uri = uri;
        IssuedAt = issuedAt;
        Expires = expires;
        Bits = statusList.Bits;
        CompressedStatusList = compressedWriter.WrittenSpan.ToArray();
    }

    /// <summary>
    /// Gets the credentials that sign the token.
    /// </summary>
    public JoseSigningCredentials SigningCredentials { get; }

    /// <summary>
    /// Gets the value of the <c>iss</c> claim.
    /// </summary>
    public string Issuer { get; }

    /// <summary>
    /// Gets the value of the <c>sub</c> claim: the URI the list is served at.
    /// </summary>
    public string Uri { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the value of the <c>exp</c> claim.
    /// </summary>
    public DateTimeOffset Expires { get; }

    /// <summary>
    /// Gets the number of bits of each status: the <c>bits</c> member of the <c>status_list</c> claim.
    /// </summary>
    public int Bits { get; }

    /// <summary>
    /// Gets the compressed status list, as the list stood when the builder was created: what the <c>lst</c> member of
    /// the <c>status_list</c> claim carries, before its base64url encoding.
    /// </summary>
    public ReadOnlyMemory<byte> CompressedStatusList { get; }

    /// <summary>
    /// Gets the time to live of the token, written as the <c>ttl</c> claim in whole seconds: how long a verifier may
    /// cache it. It is <see langword="null"/> (the default) to write no <c>ttl</c> claim.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not positive or not a whole number of seconds.
    /// </exception>
    public TimeSpan? TimeToLive
    {
        get;
        init
        {
            if (value is { } timeToLive)
            {
                if (!StatusListToken.IsValidTimeToLive(timeToLive))
                    throw new ArgumentOutOfRangeException(
                        nameof(value),
                        value,
                        "The time to live must be a positive, whole number of seconds."
                    );
            }

            field = value;
        }
    }

    /// <summary>
    /// Builds the <see cref="JwtEncodingParameters"/> of the status list token.
    /// </summary>
    /// <returns>The parameters that encode the token with <c>IJwtEncoder</c>.</returns>
    public JwtEncodingParameters Build()
    {
        var lst = BinaryTextEncoding.EncodeToString(
            CompressedStatusList.Span,
            BinaryTextFormat.Base64UrlStrict
        );
        var statusList = new Dictionary<string, object>(2, StringComparer.Ordinal)
        {
            [StatusListMemberNames.Bits] = Bits,
            [StatusListMemberNames.Lst] = lst,
        };
        var claimCount = TimeToLive is null ? 2 : 3;
        var claims = new Dictionary<string, object>(claimCount, StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Sub] = Uri,
            [JoseClaimNames.Payload.StatusList] = statusList,
        };

        if (TimeToLive is { } timeToLive)
        {
            claims[JoseClaimNames.Payload.Ttl] = (long)timeToLive.TotalSeconds;
        }

        return new JwtEncodingParameters
        {
            TokenType = JoseTokenTypes.StatusListJwt,
            EnsureTokenLifetime = false,
            SigningCredentials = SigningCredentials,
            Issuer = Issuer,
            IssuedAt = IssuedAt,
            Expires = Expires,
            ExtraPayloadClaims = claims,
        };
    }
}
