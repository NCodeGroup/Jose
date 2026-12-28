// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// The policy a presentation of a Selective Disclosure JWT is verified against (RFC 9901 §7).
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
[PublicAPI]
public sealed class SdJwtVerificationParameters
{
    /// <summary>
    /// Gets the whole policy of the issuer-signed JWT: the issuer's keys, the signature algorithms it may use, which
    /// must be set, and the issuer, lifetime and claim requirements, which the validator judges on the issuer-signed
    /// payload before any disclosure is resolved. An encrypted issuer-signed JWT is never accepted, whatever decryption
    /// keys the parameters name.
    /// </summary>
    public required JwtValidationParameters IssuerJwtParameters { get; init; }

    /// <summary>
    /// Gets what the verifier requires of the Key Binding JWT, or <c>null</c> when the verifier requires no key
    /// binding, in which case a Key Binding JWT the presentation carries is not verified.
    /// </summary>
    public SdJwtKeyBindingRequirement? KeyBinding { get; init; }

    /// <summary>
    /// Gets the profile the issuer-signed JWT must conform to, such as <see cref="SdJwtProfiles.SdJwtVc"/>, or
    /// <c>null</c> for a plain SD-JWT.
    /// </summary>
    public SdJwtProfile? Profile { get; init; }

    /// <summary>
    /// Gets the octets of the Type Metadata document of the credential's <c>vct</c> as the caller retrieved them, or
    /// <c>null</c> when the caller has none. When the octets are given, a credential under a profile that requires
    /// <c>vct</c> and that carries <c>vct#integrity</c> is refused unless they match it; when they are <c>null</c>, its
    /// <c>vct#integrity</c> is checked for its form alone. The document is never parsed, and it is ignored when the
    /// credential carries no <c>vct#integrity</c>. The verifier reads the octets during each call to
    /// <see cref="ISdJwtVerifier.VerifyAsync"/> and keeps none of them, so they must stay unchanged until that call
    /// completes.
    /// </summary>
    // See ADR-1653 decision 4.
    [Experimental("NCJEXP0001")]
    public ReadOnlyMemory<byte>? TypeMetadataDocument { get; init; }

    /// <summary>
    /// Gets how the verifier checks the credential's status in a Token Status List, after every other rule passes,
    /// or <c>null</c> when it checks none. A <c>TokenStatusRequirement</c> in <see cref="IssuerJwtParameters"/>
    /// checks a status too, but can't accept a list that can't be fetched.
    /// </summary>
    // See ADR-1732.
    [Experimental("NCJEXP0002")]
    public SdJwtStatusCheck? StatusCheck { get; init; }
}
