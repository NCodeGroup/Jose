// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1652 decisions 3 to 5.
public sealed class SdJwtX509ChainTests : BaseTests
{
    private const string Audience = "https://verifier.example";
    private const string Nonce = "n-0S6_WzA2Mj";

    private SdJwtTestHost Host { get; } = new();

    private SdJwtTestCertificates Certificates { get; } = new();

    /// <inheritdoc />
    protected override async ValueTask DisposeAsyncCore()
    {
        Certificates.Dispose();
        await Host.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    /// <summary>
    /// Issues an SD-JWT VC signed with the certificate's key, and presents it with every disclosure.
    /// </summary>
    /// <param name="leaf">The end-entity certificate with its private key.</param>
    /// <param name="issuer">The <c>iss</c> claim, or <c>null</c> for none.</param>
    /// <param name="includeCertificateChain"><c>true</c> to write <c>x5c</c>.</param>
    /// <param name="withKeyBinding"><c>true</c> to add a Key Binding JWT.</param>
    /// <param name="cancellationToken">A token to cancel the issuance and the presentation.</param>
    /// <returns>The presentation.</returns>
    private async ValueTask<string> IssueAndPresentAsync(
        X509Certificate2 leaf,
        string? issuer,
        bool includeCertificateChain,
        bool withKeyBinding,
        CancellationToken cancellationToken
    )
    {
        var factory = Host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var signingKey = Certificates.CreateSigningKey(factory, leaf);
        var issuerMember = issuer is null ? string.Empty : $"\"iss\": \"{issuer}\",";
        var claimsJson = $$"""
            {
              {{issuerMember}}
              "vct": "https://credentials.example/identity",
              "given_name": "John"
            }
            """;
        var issued = await Host.Issuer.IssueAsync(
            new SdJwtIssuanceOptions
            {
                SigningCredentials = Host.CreateCredentials(signingKey),
                Claims = JsonElement.Parse(claimsJson),
                DisclosablePaths = ["/given_name"],
                HolderKey = Host.HolderJwk,
                Profile = SdJwtProfiles.SdJwtVc,
                IncludeCertificateChain = includeCertificateChain,
            },
            cancellationToken
        );
        return await Host.Holder.CreatePresentationAsync(
            new SdJwtPresentationOptions
            {
                SdJwt = issued,
                Disclosures = [.. issued.Disclosures],
                KeyBinding = withKeyBinding
                    ? new SdJwtKeyBindingOptions
                    {
                        SigningCredentials = Host.HolderCredentials,
                        Audience = Audience,
                        Nonce = Nonce,
                    }
                    : null,
            },
            cancellationToken
        );
    }

    /// <summary>
    /// Verifies a presentation with the key of its <c>x5c</c> chain, which must build to the trust anchor.
    /// </summary>
    /// <param name="presentation">The presentation.</param>
    /// <param name="trustAnchor">The certificate the chain must build to.</param>
    /// <param name="withKeyBinding"><c>true</c> to require a Key Binding JWT.</param>
    /// <param name="cancellationToken">A token to cancel the verification.</param>
    /// <returns>The result.</returns>
    private ValueTask<SdJwtVerificationResult> VerifyAsync(
        string presentation,
        X509Certificate2 trustAnchor,
        bool withKeyBinding,
        CancellationToken cancellationToken
    )
    {
        var resolver = Host.ServiceProvider.GetRequiredService<IX509ChainKeyResolver>();
        var issuerJwtParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
        }.UseX509CertificateChain(resolver, [trustAnchor]);
        var requirement = new SdJwtKeyBindingRequirement
        {
            Audience = Audience,
            Nonce = Nonce,
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
            MaxAge = TimeSpan.FromMinutes(5),
        };
        var parameters = new SdJwtVerificationParameters
        {
            IssuerJwtParameters = issuerJwtParameters,
            KeyBinding = withKeyBinding ? requirement : null,
            Profile = SdJwtProfiles.SdJwtVc,
        };
        return Host.Verifier.VerifyAsync(presentation, parameters, cancellationToken);
    }

    #region VerifyAsync Tests

    [Fact]
    public async Task VerifyAsync_ChainWithKeyBinding_VerifiesAndNamesTheCertificate()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            SdJwtTestCertificates.IssuerUri,
            true,
            true,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            Certificates.Root,
            true,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal("CN=Test Issuer", result.IssuerCertificateSubject);
        Assert.NotNull(result.KeyBinding);
    }

    [Fact]
    public async Task VerifyAsync_ChainWithoutKeyBinding_VerifiesAndNamesTheCertificate()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            SdJwtTestCertificates.IssuerUri,
            true,
            false,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            Certificates.Root,
            false,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal("CN=Test Issuer", result.IssuerCertificateSubject);
    }

    [Fact]
    public async Task VerifyAsync_CredentialWithoutIss_Verifies()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            null,
            true,
            false,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            Certificates.Root,
            false,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_IssNotAUriNameOfTheCertificate_FailsWithInvalidIssuer()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            "https://other.example/vc",
            true,
            false,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            Certificates.Root,
            false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_ChainThatDoesNotBuildToTheAnchor_FailsWithInvalidCertificate()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            SdJwtTestCertificates.IssuerUri,
            true,
            false,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            Certificates.SelfIssuedLeaf,
            false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_NoChain_FailsWithKeyNotFound()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            SdJwtTestCertificates.IssuerUri,
            false,
            false,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            Certificates.Root,
            false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_ResolverThatRecordsNoCertificate_FailsWithInvalidCertificate()
    {
        var presentation = await IssueAndPresentAsync(
            Certificates.Leaf,
            "https://other.example/vc",
            true,
            false,
            CancellationToken.None
        );
        var factory = Host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var key = factory.Create(new KeyMetadata(), Certificates.Leaf);
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        resolver
            .Setup(x =>
                x.ResolveAsync(
                    It.IsAny<JoseToken>(),
                    It.IsAny<IReadOnlyList<X509Certificate2>>(),
                    X509RevocationMode.NoCheck,
                    It.IsAny<IPropertyBag>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(new ValueTask<IEnumerable<SecretKey>>([key]))
            .Verifiable();
        var parameters = new SdJwtVerificationParameters
        {
            IssuerJwtParameters = new JwtValidationParameters
            {
                ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
            }.UseX509CertificateChain(resolver.Object, [Certificates.Root]),
            Profile = SdJwtProfiles.SdJwtVc,
        };

        var result = await Host.Verifier.VerifyAsync(
            presentation,
            parameters,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, result.FailureCode);
    }

    #endregion
}
