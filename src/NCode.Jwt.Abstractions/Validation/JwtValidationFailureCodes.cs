// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.Validation;

/// <summary>
/// The known codes of a <c>JSON Web Token (JWT)</c> validation failure. Carried on
/// <see cref="JwtValidationException.FailureCode"/> so a caller can tell why a token failed without matching on the
/// text of the failure reason.
/// </summary>
/// <remarks>
/// The codes are an open vocabulary: a validation handler or requirement that fails a token for its own cause passes a
/// code of its own. Codes are compared ordinally.
/// </remarks>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public static class JwtValidationFailureCodes
{
    /// <summary>
    /// The token is malformed or structurally unacceptable; this is the default code.
    /// </summary>
    public const string InvalidToken = "invalid_token";

    /// <summary>
    /// A header names an algorithm outside the allow-list, or the <c>alg</c> header is <c>none</c>.
    /// </summary>
    public const string AlgorithmNotPermitted = "algorithm_not_permitted";

    /// <summary>
    /// No candidate key exists to verify or decrypt the token with.
    /// </summary>
    public const string KeyNotFound = "key_not_found";

    /// <summary>
    /// No candidate key verified the signature of the token.
    /// </summary>
    public const string InvalidSignature = "invalid_signature";

    /// <summary>
    /// No candidate key decrypted the token.
    /// </summary>
    public const string DecryptionFailed = "decryption_failed";

    /// <summary>
    /// A claim-value requirement failed; this is the default code of a claim-value requirement.
    /// </summary>
    public const string InvalidClaim = "invalid_claim";

    /// <summary>
    /// The <c>iss</c> requirement failed.
    /// </summary>
    public const string InvalidIssuer = "invalid_issuer";

    /// <summary>
    /// The <c>aud</c> requirement failed.
    /// </summary>
    public const string InvalidAudience = "invalid_audience";

    /// <summary>
    /// The <c>typ</c> header is missing or is not an allowed token type.
    /// </summary>
    public const string InvalidTokenType = "invalid_token_type";

    /// <summary>
    /// The <c>exp</c> claim has passed, beyond the clock skew.
    /// </summary>
    public const string Expired = "expired";

    /// <summary>
    /// The <c>nbf</c> or <c>iat</c> claim is in the future, beyond the clock skew.
    /// </summary>
    public const string NotYetValid = "not_yet_valid";

    /// <summary>
    /// A lifetime claim is malformed or missing when required, <c>nbf</c> is after <c>exp</c>, or the lifetime exceeds
    /// the maximum.
    /// </summary>
    public const string InvalidLifetime = "invalid_lifetime";

    /// <summary>
    /// The signing certificate is outside its validity period.
    /// </summary>
    public const string InvalidCertificate = "invalid_certificate";

    /// <summary>
    /// An assertion requirement returned <see langword="false"/>.
    /// </summary>
    public const string AssertionFailed = "assertion_failed";

    /// <summary>
    /// The replay cache already holds the token's <c>iss</c> and <c>jti</c>: the token was presented before.
    /// </summary>
    // See ADR-1629 decision 6.
    public const string TokenReplayed = "token_replayed";

    /// <summary>
    /// The replay cache could not answer, so the token's replay was not checked and the validation failed closed. An
    /// HTTP host answers it with <c>503 Service Unavailable</c>, never <c>401</c>.
    /// </summary>
    // See ADR-1630.
    public const string ReplayCacheUnavailable = "replay_cache_unavailable";

    /// <summary>
    /// A claim the token must carry is absent, <c>null</c> or an empty string, such as the <c>sub</c>,
    /// <c>client_id</c> or <c>jti</c> of a JWT access token.
    /// </summary>
    // See ADR-1644.
    public const string MissingRequiredClaim = "missing_required_claim";

    /// <summary>
    /// An ID token's <c>azp</c> claim is present and is not the client identifier.
    /// </summary>
    // See ADR-1644.
    public const string InvalidAuthorizedParty = "invalid_authorized_party";

    /// <summary>
    /// An ID token's <c>nonce</c> claim is missing or is not the value the caller sent.
    /// </summary>
    // See ADR-1644.
    public const string InvalidNonce = "invalid_nonce";

    /// <summary>
    /// An ID token's <c>auth_time</c> claim is missing, or older than the <c>max_age</c> the caller sent allows.
    /// </summary>
    // See ADR-1644.
    public const string InvalidAuthTime = "invalid_auth_time";

    /// <summary>
    /// An ID token's <c>acr</c> claim is missing or is not one the caller accepts.
    /// </summary>
    // See ADR-1644.
    public const string InvalidAcr = "invalid_acr";

    /// <summary>
    /// The <c>at_hash</c> claim does not match the access token the caller supplies, or is missing where the caller
    /// requires it.
    /// </summary>
    // See ADR-1644.
    public const string InvalidAccessTokenHash = "invalid_at_hash";

    /// <summary>
    /// The <c>c_hash</c> claim does not match the authorization code the caller supplies, or is missing where the
    /// caller requires it.
    /// </summary>
    // See ADR-1644.
    public const string InvalidCodeHash = "invalid_c_hash";

    /// <summary>
    /// The <c>sub</c> claim is not the expected value, such as a client assertion's that is not the client
    /// identifier, or a status list token's that is not the URI the referencing token names.
    /// </summary>
    // See ADR-1644.
    public const string InvalidSubject = "invalid_subject";

    /// <summary>
    /// The <c>client_id</c> claim is missing or is not the expected value, such as a request object's that is not the
    /// <c>client_id</c> of the authorization request that carries it.
    /// </summary>
    // See ADR-1644.
    public const string InvalidClientId = "invalid_client_id";

    /// <summary>
    /// A claim the token must not carry is present, whatever its value, such as the <c>nonce</c> of a logout token.
    /// </summary>
    // See ADR-1644.
    public const string ProhibitedClaim = "prohibited_claim";

    /// <summary>
    /// The <c>events</c> claim is missing, is not a JSON object of event objects each named once, is empty, or lacks an
    /// event the validation requires.
    /// </summary>
    // See ADR-1644.
    public const string InvalidEvents = "invalid_events";

    /// <summary>
    /// A claim the JWE header of a Nested JWT replicates, such as <c>iss</c>, <c>sub</c> or <c>aud</c>, isn't
    /// identical to the payload's claim of the same name, or the payload doesn't carry it.
    /// </summary>
    // See ADR-1710.
    public const string InvalidReplicatedClaim = "invalid_replicated_claim";

    /// <summary>
    /// The token's <c>status</c> claim has no <c>status_list</c>, an <c>idx</c> that is not a non-negative whole
    /// number, or a <c>uri</c> that is not a string.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string InvalidStatusReference = "invalid_status_reference";

    /// <summary>
    /// The resolver of the status list token threw, other than for the caller's cancellation, so the token's status
    /// was not checked and the validation failed closed. An outage, as <see cref="ReplayCacheUnavailable"/> is.
    /// </summary>
    // See ADR-1651 decisions 6 and 7.
    [Experimental("NCJEXP0002")]
    public const string StatusListUnavailable = "status_list_unavailable";

    /// <summary>
    /// The status list token failed its read: the read's exception, with its own code, is the inner one.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string StatusListRejected = "status_list_rejected";

    /// <summary>
    /// The token's status is <c>INVALID</c> and the requirement does not accept it.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string TokenRevoked = "token_revoked";

    /// <summary>
    /// The token's status is <c>SUSPENDED</c> and the requirement does not accept it.
    /// </summary>
    // See ADR-1651 decision 6.
    [Experimental("NCJEXP0002")]
    public const string TokenSuspended = "token_suspended";

    /// <summary>
    /// The token's status is any other value that the requirement does not accept.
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
