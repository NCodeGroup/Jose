// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Cwt;

/// <summary>
/// Contains the integer keys of the CWT claims this library knows (RFC 8392 §4, RFC 8747, RFC 9200). The keys are the
/// known ones, never all of them: a claims set carries any integer or text key.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
[PublicAPI]
public static class CwtClaimKeys
{
    /// <summary>
    /// The <c>iss</c> claim, the issuer.
    /// </summary>
    public const long Issuer = 1;

    /// <summary>
    /// The <c>sub</c> claim, the subject.
    /// </summary>
    public const long Subject = 2;

    /// <summary>
    /// The <c>aud</c> claim, the audience.
    /// </summary>
    public const long Audience = 3;

    /// <summary>
    /// The <c>exp</c> claim, the expiration time.
    /// </summary>
    public const long ExpirationTime = 4;

    /// <summary>
    /// The <c>nbf</c> claim, the time before which the token is not valid.
    /// </summary>
    public const long NotBefore = 5;

    /// <summary>
    /// The <c>iat</c> claim, the time at which the token is issued.
    /// </summary>
    public const long IssuedAt = 6;

    /// <summary>
    /// The <c>cti</c> claim, the token identifier.
    /// </summary>
    public const long CwtId = 7;

    /// <summary>
    /// The <c>cnf</c> claim, the confirmation method (RFC 8747).
    /// </summary>
    public const long Confirmation = 8;

    /// <summary>
    /// The <c>scope</c> claim (RFC 9200).
    /// </summary>
    public const long Scope = 9;

    /// <summary>
    /// The <c>status</c> claim, which holds a token's reference to its status (draft-ietf-oauth-status-list-21
    /// §14.3.1, the requested value 65535).
    /// </summary>
    // See ADR-1648 decision 3.
    [Experimental("NCJEXP0002")]
    public const long Status = 65535;

    /// <summary>
    /// The <c>status_list</c> claim, which holds the status list of a status list token (draft-ietf-oauth-status-list-21
    /// §14.3.1, the requested value 65533).
    /// </summary>
    // See ADR-1648 decision 3.
    [Experimental("NCJEXP0002")]
    public const long StatusList = 65533;

    /// <summary>
    /// The <c>ttl</c> claim, the number of seconds a consumer may cache a status list token
    /// (draft-ietf-oauth-status-list-21 §14.3.1, the requested value 65534).
    /// </summary>
    // See ADR-1648 decision 3.
    [Experimental("NCJEXP0002")]
    public const long TimeToLive = 65534;
}
