// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.Issuance;

/// <summary>
/// Contains the parameters used to issue a JSON Web Token (JWT).
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1686.
[PublicAPI]
public sealed class JwtIssuanceParameters
{
    /// <summary>
    /// Gets the value that will be used in the <c>typ</c> header parameter. The default value is <c>JWT</c>.
    /// </summary>
    public string TokenType { get; init; } = JoseTokenTypes.Jwt;

    /// <summary>
    /// Gets a value indicating whether the issuer supplies the lifetime claims the JWT does not set — <c>iat</c>,
    /// <c>nbf</c>, and an <c>exp</c> <see cref="JwtIssuerOptions.DefaultTokenLifetime"/> after <c>iat</c>. Set it to
    /// <c>false</c> for a JWT that is not a token with a lifetime, such as a JWT token introspection response
    /// (RFC 9701), which carries <c>iat</c> but no <c>exp</c> so it cannot pass for an access token. The default value
    /// is <c>true</c>.
    /// </summary>
    public bool EnsureTokenLifetime { get; init; } = true;

    /// <summary>
    /// Gets a boolean indicating whether to add the secret's <c>kid</c> value (if present) to the JWT header. The
    /// default value is <c>true</c>.
    /// </summary>
    public bool AddKeyIdHeader { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether the signed JWT carries the <c>x5c</c> header parameter: the signing key's
    /// certificate, then the certificates of its issuers, each as the base64 of its DER (RFC 7515 §4.1.6), so a
    /// validator takes the key from the chain once it builds to a trust anchor the validator names. It needs
    /// <see cref="SigningCredentials"/> whose key carries its certificate, and the <c>x5c</c> replaces one that
    /// <see cref="ExtraSignatureHeaderClaims"/> holds. The default value is <c>false</c>.
    /// </summary>
    // See ADR-1681.
    public bool IncludeCertificateChain { get; init; }

    /// <summary>
    /// Gets the <see cref="JoseSigningCredentials"/> that is used to sign the token. If both
    /// <see cref="SigningCredentials"/> and <see cref="EncryptionCredentials"/> are specified, then the result will be
    /// a Nested JWT: the signed JWS is encrypted into a JWE whose <c>cty</c> header is <c>JWT</c> (<c>RFC 7519</c>
    /// §5.2). Both credentials cannot be <c>null</c>.
    /// </summary>
    public JoseSigningCredentials? SigningCredentials { get; init; }

    /// <summary>
    /// Gets the <see cref="JoseEncryptionCredentials"/> that is used to encrypt the token. If both
    /// <see cref="SigningCredentials"/> and <see cref="EncryptionCredentials"/> are specified, then the result will be
    /// a Nested JWT: the signed JWS is encrypted into a JWE whose <c>cty</c> header is <c>JWT</c> (<c>RFC 7519</c>
    /// §5.2). Both credentials cannot be <c>null</c>.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets the value of the <c>iss</c> claim.
    /// </summary>
    public string? Issuer { get; init; }

    /// <summary>
    /// Gets the audiences of the token, the value of its <c>aud</c> claim: one is written as a string, several as an
    /// array, and none as no claim. The collection is copied when it is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyList<string> Audiences
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>
    /// Gets the value of the <c>nbf</c> claim.
    /// </summary>
    public DateTimeOffset? NotBefore { get; init; }

    /// <summary>
    /// Gets the value of the <c>exp</c> claim.
    /// </summary>
    public DateTimeOffset? Expires { get; init; }

    /// <summary>
    /// Gets the collection of <see cref="Claim"/> values that will be added to the payload. The collection is copied
    /// when it is set.
    /// </summary>
    public IReadOnlyCollection<Claim>? SubjectClaims
    {
        get;
        init => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets the token's reference to its status in a Token Status List, written as the <c>status_list</c> member of the
    /// <c>status</c> claim (draft-ietf-oauth-status-list-21 §6.2). It replaces a <c>status</c> claim that
    /// <see cref="SubjectClaims"/> or <see cref="ExtraPayloadClaims"/> holds, as each typed claim does.
    /// </summary>
    [Experimental("NCJEXP0002")]
    public StatusListReference? StatusListReference { get; init; }

    /// <summary>
    /// Gets the extra claims that will be added to the payload, copied in their order when they are set.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims
    {
        get;
        init => field = ClaimDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets the extra claims that will be added to the signature header, copied in their order when they are set.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraSignatureHeaderClaims
    {
        get;
        init => field = ClaimDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets the extra claims that will be added to the encryption header, copied in their order when they are set.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraEncryptionHeaderClaims
    {
        get;
        init => field = ClaimDictionaries.CopyInOrder(value);
    }
}
