// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.StatusLists;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// The base of every token profile's builder. It takes what the JWT issuer writes beside a profile's type and claims:
/// the signature header's <c>kid</c>, <c>x5c</c> and other parameters, and the token's <c>status</c> claim, which each
/// builder's <see cref="Build"/> passes to the <see cref="JwtIssuanceParameters"/> it returns.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1685.
[PublicAPI]
public abstract class JwtProfileBuilder
{
    /// <summary>
    /// Initializes a new instance of the <see cref="JwtProfileBuilder"/> class. Only the builders of this assembly
    /// derive from it.
    /// </summary>
    private protected JwtProfileBuilder() { }

    /// <summary>
    /// Gets a value indicating whether the signature header carries the signing key's <c>kid</c>, when the key has
    /// one, as <see cref="JwtIssuanceParameters.AddKeyIdHeader"/> does. The default value is <see langword="true"/>.
    /// </summary>
    public bool AddKeyIdHeader { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether the signature header carries the <c>x5c</c> header parameter, the signing key's
    /// certificate and the certificates of its issuers, as <see cref="JwtIssuanceParameters.IncludeCertificateChain"/>
    /// does: the issuer throws <see cref="ArgumentException"/> when the signing key carries no certificate. The
    /// default value is <see langword="false"/>.
    /// </summary>
    public bool IncludeCertificateChain { get; init; }

    /// <summary>
    /// Gets other parameters of the signature header, such as <c>x5t#S256</c>, or <see langword="null"/> (the default)
    /// for none, as <see cref="JwtIssuanceParameters.ExtraSignatureHeaderClaims"/> takes them: the issuer's own
    /// <c>typ</c>, <c>alg</c>, <c>kid</c> and <c>x5c</c> replace one of the same name. The builder copies them, in their
    /// order, when they are set, so a later change to the caller's dictionary doesn't reach the token.
    /// </summary>
    // See ADR-1686 decision 2.
    public IReadOnlyDictionary<string, object>? ExtraSignatureHeaderClaims
    {
        get;
        init => field = ClaimDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets the token's reference to its status in a Token Status List, which the issuer writes as the
    /// <c>status</c> claim, as <see cref="JwtIssuanceParameters.StatusListReference"/> does, or
    /// <see langword="null"/> (the default) for none. While it is set, <see cref="Build"/> refuses a <c>status</c>
    /// claim among the builder's extra claims or parameters.
    /// </summary>
    [Experimental("NCJEXP0002")]
    public StatusListReference? StatusListReference { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the token: the profile's type and claims, and the settings of
    /// this class.
    /// </summary>
    /// <returns>The parameters that issue the token with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// A value the builder writes is not valid, or <see cref="StatusListReference"/> is set and the builder's extra
    /// claims or parameters hold a <c>status</c> claim.
    /// </exception>
    public abstract JwtIssuanceParameters Build();

    /// <summary>
    /// Refuses a <c>status</c> claim among the claims a builder writes while <see cref="StatusListReference"/> is
    /// set, since the reference would replace it.
    /// </summary>
    /// <param name="claims">The payload claims the builder writes from the caller's extra claims or parameters.</param>
    /// <exception cref="InvalidOperationException">
    /// <see cref="StatusListReference"/> is set and <paramref name="claims"/> holds a <c>status</c> claim.
    /// </exception>
    // See ADR-1685 decision 3.
    private protected void ThrowIfStatusClaimIsHeld(IReadOnlyDictionary<string, object> claims)
    {
        if (claims.ContainsKey(JoseClaimNames.Payload.Status))
            ThrowIfStatusClaimIsHeld(JoseClaimNames.Payload.Status);
    }

    /// <summary>
    /// Refuses a claim of type <paramref name="claimType"/> while <see cref="StatusListReference"/> is set and the
    /// type is <c>status</c>, since the reference would replace it.
    /// </summary>
    /// <param name="claimType">The type of a claim the builder writes from the caller's claims.</param>
    /// <exception cref="InvalidOperationException">
    /// <see cref="StatusListReference"/> is set and <paramref name="claimType"/> is <c>status</c>.
    /// </exception>
    // See ADR-1685 decision 3.
    private protected void ThrowIfStatusClaimIsHeld(string claimType)
    {
        if (
            StatusListReference is not null
            && string.Equals(claimType, JoseClaimNames.Payload.Status, StringComparison.Ordinal)
        )
            throw new InvalidOperationException(
                "The claims hold the 'status' claim, which StatusListReference writes."
            );
    }
}
