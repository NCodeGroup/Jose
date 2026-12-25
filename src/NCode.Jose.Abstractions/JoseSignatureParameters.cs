// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose.Credentials;

namespace NCode.Jose;

/// <summary>
/// Contains the credentials and parameters for a single signature of a JWS token. A JWS token always has at least one
/// signature; the compact serialization carries exactly one (and cannot carry an unprotected header), while the JSON
/// serialization may carry several.
/// </summary>
/// <param name="signingCredentials">The <see cref="JoseSigningCredentials"/> that are used to produce this
/// signature.</param>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1686.
[PublicAPI]
public sealed class JoseSignatureParameters(JoseSigningCredentials signingCredentials)
{
    /// <summary>
    /// Gets the <see cref="JoseSigningCredentials"/> that are used to produce this signature.
    /// </summary>
    public JoseSigningCredentials SigningCredentials { get; } = signingCredentials;

    /// <summary>
    /// Gets the value for the <c>typ</c> JOSE header parameter that is emitted into this signature's protected header.
    /// The default value is <c>JWT</c>. Use <c>null</c> or an empty string to omit the header.
    /// </summary>
    public string? TokenType { get; init; } = JoseTokenTypes.Jwt;

    /// <summary>
    /// Gets a boolean indicating whether to add the secret's <c>kid</c> value to this signature's protected header. The
    /// default value is <c>true</c>.
    /// </summary>
    public bool AddKeyIdHeader { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether this signature's protected header carries the <c>x5c</c> header parameter: the
    /// signing key's certificate, then the certificates of its issuers, each as the base64 of its DER
    /// (RFC 7515 §4.1.6), so a verifier takes the key from the chain once it builds to a trust anchor the verifier
    /// names. The signing key must carry its certificate, and the <c>x5c</c> replaces one that
    /// <see cref="ProtectedHeaders"/> holds. The default value is <c>false</c>.
    /// </summary>
    // See ADR-1681.
    public bool IncludeCertificateChain { get; init; }

    /// <summary>
    /// Gets any additional members to include in this signature's JOSE Protected Header, which <b>is</b> integrity
    /// protected by the signature. The default value is <c>null</c>. The collection is copied when it is set.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ProtectedHeaders
    {
        get;
        init => field = HeaderDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets any additional members to include in this signature's JWS Unprotected Header, which is <b>not</b> integrity
    /// protected by the signature. This is only valid for the JSON serialization. The default value is <c>null</c>. The
    /// collection is copied when it is set.
    /// </summary>
    public IReadOnlyDictionary<string, object>? UnprotectedHeaders
    {
        get;
        init => field = HeaderDictionaries.CopyInOrder(value);
    }
}
