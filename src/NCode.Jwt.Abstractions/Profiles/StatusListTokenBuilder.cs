// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtIssuanceParameters"/> of a JWT status list token
/// (draft-ietf-oauth-status-list-21 §5.1): a <c>typ</c> of <c>statuslist+jwt</c> with the <c>iss</c>, <c>sub</c>,
/// <c>iat</c>, <c>exp</c> and <c>status_list</c> claims, and a <c>ttl</c> claim when one is set. The list is compressed
/// when the builder is created, so <see cref="Build"/> is a snapshot of it.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1643 decision 6 and ADR-1650 decision 6.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class StatusListTokenBuilder : JwtProfileBuilder
{
    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListTokenBuilder"/> class with the credentials and the claims
    /// that draft 21 §5.1 requires but <c>iat</c>, which <see cref="IssuedAt"/> sets; this library always writes an
    /// <c>exp</c> claim.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the token.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the issuer of the status list.</param>
    /// <param name="uri">The value of the <c>sub</c> claim, the URI the list is served at.</param>
    /// <param name="statusList">The status list, which is compressed here: a later change to it is not written.</param>
    /// <param name="expires">The value of the <c>exp</c> claim, when the token expires.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/>, <paramref name="issuer"/>, <paramref name="uri"/> or
    /// <paramref name="statusList"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> or <paramref name="uri"/> is empty.
    /// </exception>
    // See ADR-1650 decision 6.
    public StatusListTokenBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        string uri,
        TokenStatusList statusList,
        DateTimeOffset expires
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentException.ThrowIfNullOrEmpty(uri);
        ArgumentNullException.ThrowIfNull(statusList);

        // A status list holds no secret, so its scratch writer isn't sensitive.
        using var compressedWriter = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        statusList.Compress(compressedWriter);

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        Uri = uri;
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
    /// Gets the value of the <c>iat</c> claim, when the token is issued. When it is <see langword="null"/> (the
    /// default), the issuer writes the current time of its <see cref="TimeProvider"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not before <see cref="Expires"/>.</exception>
    // See ADR-1650 decision 6.
    public DateTimeOffset? IssuedAt
    {
        get;
        init
        {
            if (value is { } issuedAt && Expires <= issuedAt)
                throw new ArgumentOutOfRangeException(
                    nameof(value),
                    value,
                    TokenProfileClaims.ExpiresNotAfterIssuedMessage
                );

            field = value;
        }
    }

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
    /// Builds the <see cref="JwtIssuanceParameters"/> of the status list token.
    /// </summary>
    /// <returns>The parameters that issue the token with <c>IJwtIssuer</c>.</returns>
    public override JwtIssuanceParameters Build()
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

        // See ADR-1643 decision 6: the token carries exp, so the issuer supplies iat when IssuedAt is null.
        return new JwtIssuanceParameters
        {
            TokenType = JoseTokenTypes.StatusListJwt,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            Issuer = Issuer,
            IssuedAt = IssuedAt,
            Expires = Expires,
            ExtraPayloadClaims = claims,
        };
    }
}
