// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// The outcome of verifying a presentation of a Selective Disclosure JWT: the disclosed claims with every disclosure
/// resolved into place, or the code of the rule the presentation failed.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
[PublicAPI]
public sealed class SdJwtVerificationResult
{
    private SdJwtVerificationResult() { }

    /// <summary>
    /// Creates the result of a presentation that passed every check, with none of the values of an SD-JWT VC: no
    /// <see cref="CredentialType"/>, no <see cref="CredentialTypeAliases"/> and no
    /// <see cref="IssuerCertificateSubject"/>.
    /// </summary>
    /// <param name="sdJwt">The parsed presentation.</param>
    /// <param name="issuerJwt">The decoded issuer-signed JWT.</param>
    /// <param name="claims">The claims with every disclosure resolved into place and the selective disclosure members
    /// removed.</param>
    /// <param name="disclosures">Each presented disclosure, resolved to its place in <paramref name="claims"/>.</param>
    /// <param name="keyBinding">The verified Key Binding JWT, or <c>null</c> when none was required.</param>
    /// <returns>The result.</returns>
    public static SdJwtVerificationResult Success(
        SelectiveDisclosureJwt sdJwt,
        DecodedJwt issuerJwt,
        JsonElement claims,
        IReadOnlyCollection<DisclosedClaim> disclosures,
        SdJwtKeyBinding? keyBinding
    ) => Success(sdJwt, issuerJwt, claims, disclosures, keyBinding, null, [], null);

    /// <summary>
    /// Creates the result of a presentation that passed every check, whose status, when a status check applied, was
    /// read: its <see cref="IsStatusUnavailable"/> is <see langword="false"/>.
    /// </summary>
    /// <param name="sdJwt">The parsed presentation.</param>
    /// <param name="issuerJwt">The decoded issuer-signed JWT.</param>
    /// <param name="claims">The claims with every disclosure resolved into place and the selective disclosure members
    /// removed.</param>
    /// <param name="disclosures">Each presented disclosure, resolved to its place in <paramref name="claims"/>.</param>
    /// <param name="keyBinding">The verified Key Binding JWT, or <c>null</c> when none was required.</param>
    /// <param name="credentialType">The <c>vct</c> of the credential under a profile that requires it, or
    /// <c>null</c>.</param>
    /// <param name="credentialTypeAliases">The <c>aka_vcts</c> of the credential; empty when it has none.</param>
    /// <param name="issuerCertificateSubject">The subject of the <c>x5c</c> end-entity certificate whose key verified
    /// the issuer-signed JWT, or <c>null</c>.</param>
    /// <returns>The result.</returns>
    [Experimental("NCJEXP0001")]
    public static SdJwtVerificationResult Success(
        SelectiveDisclosureJwt sdJwt,
        DecodedJwt issuerJwt,
        JsonElement claims,
        IReadOnlyCollection<DisclosedClaim> disclosures,
        SdJwtKeyBinding? keyBinding,
        string? credentialType,
        IReadOnlyCollection<string> credentialTypeAliases,
        string? issuerCertificateSubject
    ) =>
        Success(
            sdJwt,
            issuerJwt,
            claims,
            disclosures,
            keyBinding,
            credentialType,
            credentialTypeAliases,
            issuerCertificateSubject,
            isStatusUnavailable: false
        );

    /// <summary>
    /// Creates the result of a presentation that passed every check, saying whether its status check accepted the
    /// credential while the resolver could not get its status.
    /// </summary>
    /// <param name="sdJwt">The parsed presentation.</param>
    /// <param name="issuerJwt">The decoded issuer-signed JWT.</param>
    /// <param name="claims">The claims with every disclosure resolved into place and the selective disclosure members
    /// removed.</param>
    /// <param name="disclosures">Each presented disclosure, resolved to its place in <paramref name="claims"/>.</param>
    /// <param name="keyBinding">The verified Key Binding JWT, or <c>null</c> when none was required.</param>
    /// <param name="credentialType">The <c>vct</c> of the credential under a profile that requires it, or
    /// <c>null</c>.</param>
    /// <param name="credentialTypeAliases">The <c>aka_vcts</c> of the credential; empty when it has none.</param>
    /// <param name="issuerCertificateSubject">The subject of the <c>x5c</c> end-entity certificate whose key verified
    /// the issuer-signed JWT, or <c>null</c>.</param>
    /// <param name="isStatusUnavailable">Whether the status check accepted the credential while the resolver could not
    /// get its status.</param>
    /// <returns>The result.</returns>
    // See ADR-1738 decision 2.
    internal static SdJwtVerificationResult Success(
        SelectiveDisclosureJwt sdJwt,
        DecodedJwt issuerJwt,
        JsonElement claims,
        IReadOnlyCollection<DisclosedClaim> disclosures,
        SdJwtKeyBinding? keyBinding,
        string? credentialType,
        IReadOnlyCollection<string> credentialTypeAliases,
        string? issuerCertificateSubject,
        bool isStatusUnavailable
    ) =>
        new()
        {
            SdJwt = sdJwt,
            IssuerJwt = issuerJwt,
            Claims = claims,
            Disclosures = [.. disclosures],
            KeyBinding = keyBinding,
            CredentialType = credentialType,
            CredentialTypeAliases = [.. credentialTypeAliases],
            IssuerCertificateSubject = issuerCertificateSubject,
            IsStatusUnavailable = isStatusUnavailable,
        };

    /// <summary>
    /// Creates the result of a presentation that failed a check.
    /// </summary>
    /// <param name="failureCode">The machine-readable code of the rule the presentation failed: one of the
    /// <see cref="SdJwtVerificationFailureCodes"/>, or a JWT validation failure code of the issuer-signed JWT.</param>
    /// <param name="failureReason">The human-readable description of the failure.</param>
    /// <returns>The result.</returns>
    public static SdJwtVerificationResult Fail(string failureCode, string failureReason)
    {
        ArgumentException.ThrowIfNullOrEmpty(failureCode);
        ArgumentNullException.ThrowIfNull(failureReason);

        return new SdJwtVerificationResult
        {
            FailureCode = failureCode,
            FailureReason = failureReason,
        };
    }

    /// <summary>
    /// Gets a value indicating whether the presentation passed every check.
    /// </summary>
    [MemberNotNullWhen(false, nameof(FailureCode))]
    [MemberNotNullWhen(false, nameof(FailureReason))]
    [MemberNotNullWhen(true, nameof(SdJwt))]
    [MemberNotNullWhen(true, nameof(IssuerJwt))]
    public bool IsValid => FailureCode is null;

    /// <summary>
    /// Gets the machine-readable code of the rule the presentation failed, or <c>null</c> when it is valid.
    /// </summary>
    public string? FailureCode { get; private init; }

    /// <summary>
    /// Gets the human-readable description of the failure, or <c>null</c> when the presentation is valid.
    /// </summary>
    public string? FailureReason { get; private init; }

    /// <summary>
    /// Gets the parsed presentation, or <c>null</c> when it is invalid.
    /// </summary>
    public SelectiveDisclosureJwt? SdJwt { get; private init; }

    /// <summary>
    /// Gets the decoded issuer-signed JWT, or <c>null</c> when the presentation is invalid.
    /// </summary>
    public DecodedJwt? IssuerJwt { get; private init; }

    /// <summary>
    /// Gets the claims with every disclosure resolved into place and the <c>_sd</c>, <c>_sd_alg</c> and <c>...</c>
    /// members removed, or an undefined element when the presentation is invalid.
    /// </summary>
    public JsonElement Claims { get; private init; }

    /// <summary>
    /// Gets each presented disclosure, resolved to its place in <see cref="Claims"/>; empty when the presentation is
    /// invalid.
    /// </summary>
    public ImmutableArray<DisclosedClaim> Disclosures { get; private init; } = [];

    /// <summary>
    /// Gets the verified Key Binding JWT, or <c>null</c> when none was required or the presentation is invalid.
    /// </summary>
    public SdJwtKeyBinding? KeyBinding { get; private init; }

    /// <summary>
    /// Gets the <c>vct</c> of the credential under a profile that requires it, or <c>null</c> when no such profile
    /// applied or the presentation is invalid.
    /// </summary>
    [Experimental("NCJEXP0001")]
    public string? CredentialType { get; private init; }

    /// <summary>
    /// Gets the <c>aka_vcts</c> of the credential: a credential is of its <see cref="CredentialType"/> and of each of
    /// these, compared ordinally; empty when it has none or the presentation is invalid.
    /// </summary>
    [Experimental("NCJEXP0001")]
    public ImmutableArray<string> CredentialTypeAliases { get; private init; } = [];

    /// <summary>
    /// Gets the subject of the <c>x5c</c> end-entity certificate whose key verified the issuer-signed JWT, or
    /// <c>null</c> when the issuer's key did not come from an <c>x5c</c> chain or the presentation is invalid.
    /// </summary>
    [Experimental("NCJEXP0001")]
    public string? IssuerCertificateSubject { get; private init; }

    /// <summary>
    /// Gets a value indicating whether the credential passed its status check unread: the resolver of the
    /// <see cref="SdJwtVerificationParameters.StatusCheck"/> could not get its status, and the check's
    /// <see cref="SdJwtStatusCheck.AcceptUnavailableStatus"/> accepted it all the same, so a revoked or suspended
    /// credential may have passed; <see langword="false"/> when its status was read, when no status check applied, or
    /// when the presentation is invalid.
    /// </summary>
    [Experimental("NCJEXP0002")]
    public bool IsStatusUnavailable { get; private init; }
}
