// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Validation;

/// <summary>
/// Contains the machine-readable codes by which CWT validation fails. A failure of the COSE layer reports its
/// <see cref="Cose.CoseFailureCodes"/> code instead. The codes are the known ones, never all of them. A code that names
/// the same concept as a JSON Web Token validation code uses the same string.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
[PublicAPI]
public static class CwtValidationFailureCodes
{
    /// <summary>
    /// The token has a shape that is not accepted, such as an encryption-only token.
    /// </summary>
    public const string InvalidToken = "invalid_token";

    /// <summary>
    /// The token does not carry the expected type.
    /// </summary>
    public const string InvalidTokenType = "invalid_token_type";

    /// <summary>
    /// A claim has a form that RFC 8392 does not allow.
    /// </summary>
    public const string InvalidClaim = "invalid_claim";

    /// <summary>
    /// A required claim is absent.
    /// </summary>
    public const string MissingClaim = "missing_claim";

    /// <summary>
    /// The issuer is not one the verifier accepts.
    /// </summary>
    public const string InvalidIssuer = "invalid_issuer";

    /// <summary>
    /// The audience of the token does not match the audiences the verifier names.
    /// </summary>
    public const string InvalidAudience = "invalid_audience";

    /// <summary>
    /// The token has expired.
    /// </summary>
    public const string Expired = "expired";

    /// <summary>
    /// The token is not yet valid.
    /// </summary>
    public const string NotYetValid = "not_yet_valid";

    /// <summary>
    /// The lifetime of the token is inconsistent or exceeds the maximum.
    /// </summary>
    public const string InvalidLifetime = "invalid_lifetime";

    /// <summary>
    /// No countersignature of the token verifies with a key of the countersignature policy the validator names.
    /// </summary>
    // See ADR-1670 decision 5.
    public const string InvalidCountersignature = "invalid_countersignature";

    /// <summary>
    /// A layer of the token carries the <c>CWT Claims</c> header parameter (RFC 9597) unprotected, or one of its claims
    /// is not in the claims set or differs from it.
    /// </summary>
    // See ADR-1731 decision 3.
    public const string InvalidHeaderClaims = "invalid_header_claims";

    /// <summary>
    /// The <c>sub</c> claim is not the expected value, such as a status list token's that is not the URI the
    /// referencing token names.
    /// </summary>
    // See ADR-1644.
    public const string InvalidSubject = "invalid_subject";

    /// <summary>
    /// The token's <c>status</c> claim is missing, or holds no <c>status_list</c> map with an unsigned <c>idx</c> and a
    /// non-empty text <c>uri</c>.
    /// </summary>
    // See ADR-1651 decision 6 and ADR-1666.
    [Experimental("NCJEXP0002")]
    public const string InvalidStatusReference = "invalid_status_reference";

    /// <summary>
    /// The resolver of the status list token threw, other than for the caller's cancellation, or answered nothing, so
    /// the token's status was not checked and the validation failed closed.
    /// </summary>
    // See ADR-1651 decisions 6 and 7.
    [Experimental("NCJEXP0002")]
    public const string StatusListUnavailable = "status_list_unavailable";

    /// <summary>
    /// The status list token failed its read: the read's exception, with its own code, is the result's exception.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string StatusListRejected = "status_list_rejected";

    /// <summary>
    /// The token's status is <c>INVALID</c> and the check does not accept it.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string TokenRevoked = "token_revoked";

    /// <summary>
    /// The token's status is <c>SUSPENDED</c> and the check does not accept it.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string TokenSuspended = "token_suspended";

    /// <summary>
    /// The token's status is any other value that the check does not accept.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string TokenStatusRefused = "token_status_refused";

    /// <summary>
    /// The status list, or the token that holds it, is malformed. It is the value of
    /// <see cref="StatusListFailureCodes.InvalidStatusList"/>.
    /// </summary>
    // See ADR-1650.
    [Experimental("NCJEXP0002")]
    public const string InvalidStatusList = StatusListFailureCodes.InvalidStatusList;

    /// <summary>
    /// The status list decompresses to more bytes than the limit allows. It is the value of
    /// <see cref="StatusListFailureCodes.StatusListTooLarge"/>.
    /// </summary>
    // See ADR-1650.
    [Experimental("NCJEXP0002")]
    public const string StatusListTooLarge = StatusListFailureCodes.StatusListTooLarge;

    /// <summary>
    /// The index of the token's status is past the end of its status list. It is the value of
    /// <see cref="StatusListFailureCodes.StatusIndexOutOfRange"/>.
    /// </summary>
    // See ADR-1650.
    [Experimental("NCJEXP0002")]
    public const string StatusIndexOutOfRange = StatusListFailureCodes.StatusIndexOutOfRange;
}
