// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1652 decision 4 and ADR-1653 decision 2.
public sealed class SdJwtVerificationResultTests : BaseTests
{
    private SdJwtTestHost Host { get; } = new();

    /// <inheritdoc />
    protected override async ValueTask DisposeAsyncCore()
    {
        await Host.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    /// <summary>
    /// Issues a plain SD-JWT with <c>given_name</c> disclosable, presents it with every disclosure, and verifies it.
    /// </summary>
    /// <param name="cancellationToken">A token to cancel the issuance, the presentation and the verification.</param>
    /// <returns>The result of the verification.</returns>
    private async ValueTask<SdJwtVerificationResult> VerifyPlainAsync(
        CancellationToken cancellationToken
    )
    {
        var issued = await Host.Issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = Host.IssuerCredentials,
                Claims = JsonElement.Parse(
                    """{"iss":"https://issuer.example","given_name":"John"}"""
                ),
                DisclosablePaths = ["/given_name"],
            },
            cancellationToken
        );
        var presentation = await Host.Holder.CreatePresentationAsync(
            new SdJwtPresentationParameters
            {
                SdJwt = issued,
                Disclosures = [.. issued.Disclosures],
            },
            cancellationToken
        );
        return await Host.Verifier.VerifyAsync(
            presentation,
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = Host.CreateIssuerJwtParameters(),
            },
            cancellationToken
        );
    }

    #region Success Tests

    [Fact]
    public async Task Success_WithoutCredentialValues_LeavesThemUnset()
    {
        var verified = await VerifyPlainAsync(CancellationToken.None);
        Assert.True(verified.IsValid, verified.FailureReason);

        var result = SdJwtVerificationResult.Success(
            verified.SdJwt,
            verified.IssuerJwt,
            verified.Claims,
            verified.Disclosures,
            verified.KeyBinding
        );

        Assert.Null(result.CredentialType);
        Assert.Empty(result.CredentialTypeAliases);
        Assert.Null(result.IssuerCertificateSubject);
    }

    [Fact]
    public async Task Success_WithCredentialValues_CarriesThem()
    {
        var verified = await VerifyPlainAsync(CancellationToken.None);
        Assert.True(verified.IsValid, verified.FailureReason);

        var result = SdJwtVerificationResult.Success(
            verified.SdJwt,
            verified.IssuerJwt,
            verified.Claims,
            verified.Disclosures,
            verified.KeyBinding,
            "https://credentials.example/identity",
            ["urn:example:identity"],
            "CN=Test Issuer"
        );

        Assert.Equal("https://credentials.example/identity", result.CredentialType);
        Assert.Equal(["urn:example:identity"], result.CredentialTypeAliases.ToArray());
        Assert.Equal("CN=Test Issuer", result.IssuerCertificateSubject);
        Assert.False(result.IsStatusUnavailable);
    }

    #endregion
}
