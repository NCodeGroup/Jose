// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1653 decisions 2 to 4.
public sealed class SdJwtVcVerificationTests : BaseTests
{
    private const string CredentialType = "https://credentials.example/identity";

    /// <summary>
    /// Gets the octets of the Type Metadata document of the credential's type.
    /// </summary>
    private static byte[] Document { get; } =
        """{"vct":"https://credentials.example/identity"}"""u8.ToArray();

    /// <summary>
    /// Gets the octets of another Type Metadata document.
    /// </summary>
    private static byte[] OtherDocument { get; } =
        """{"vct":"https://credentials.example/other"}"""u8.ToArray();

    /// <summary>
    /// Writes the <c>sha256</c> hash expression of a document.
    /// </summary>
    /// <param name="document">The octets of the document.</param>
    /// <returns>The expression, <c>sha256-</c> and the standard base64 of the hash.</returns>
    private static string Integrity(byte[] document)
    {
        var hash = SHA256.HashData(document);
        return "sha256-" + BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64);
    }

    private SdJwtTestHost Host { get; } = new();

    /// <inheritdoc />
    protected override async ValueTask DisposeAsyncCore()
    {
        await Host.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    /// <summary>
    /// Issues an SD-JWT VC under the profile, with <c>given_name</c> disclosable and the holder's key bound.
    /// </summary>
    /// <param name="extraClaims">JSON members, each followed by a comma, that join the claims.</param>
    /// <param name="cancellationToken">A token to cancel the issuance.</param>
    /// <returns>The issued SD-JWT.</returns>
    private ValueTask<SelectiveDisclosureJwt> IssueAsync(
        string extraClaims,
        CancellationToken cancellationToken
    )
    {
        var claimsJson = $$"""
            {
              {{extraClaims}}
              "iss": "https://issuer.example",
              "vct": "{{CredentialType}}",
              "given_name": "John"
            }
            """;
        return Host.Issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = Host.IssuerCredentials,
                Claims = JsonElement.Parse(claimsJson),
                DisclosablePaths = ["/given_name"],
                HolderKey = Host.HolderJwk,
                Profile = SdJwtProfiles.SdJwtVc,
            },
            cancellationToken
        );
    }

    /// <summary>
    /// Signs a hand-built issuer-signed payload and appends the empty list of disclosures.
    /// </summary>
    /// <param name="payloadJson">The JSON payload.</param>
    /// <param name="tokenType">The <c>typ</c> of the issuer-signed JWT.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The presentation, which carries no disclosure.</returns>
    private async ValueTask<string> SignAsync(
        string payloadJson,
        string tokenType,
        CancellationToken cancellationToken
    ) => await Host.SignIssuerJwtAsync(payloadJson, tokenType, cancellationToken) + "~";

    /// <summary>
    /// Verifies a presentation under a profile.
    /// </summary>
    /// <param name="presentation">The presentation.</param>
    /// <param name="withKeyBinding"><c>true</c> to require a Key Binding JWT.</param>
    /// <param name="typeMetadataDocument">The Type Metadata document, or <c>null</c>.</param>
    /// <param name="profile">The profile, or <c>null</c> for a plain SD-JWT.</param>
    /// <param name="cancellationToken">A token to cancel the verification.</param>
    /// <returns>The result.</returns>
    private ValueTask<SdJwtVerificationResult> VerifyAsync(
        string presentation,
        bool withKeyBinding,
        ReadOnlyMemory<byte>? typeMetadataDocument,
        SdJwtProfile? profile,
        CancellationToken cancellationToken
    )
    {
        var parameters = new SdJwtVerificationParameters
        {
            IssuerJwtParameters = Host.CreateIssuerJwtParameters(),
            KeyBinding = withKeyBinding ? SdJwtTestHost.CreateKeyBindingRequirement() : null,
            Profile = profile,
            TypeMetadataDocument = typeMetadataDocument,
        };
        return Host.Verifier.VerifyAsync(presentation, parameters, cancellationToken);
    }

    #region VerifyAsync Tests

    [Fact]
    public async Task VerifyAsync_CredentialWithAliases_ExposesItsTypes()
    {
        var issued = await IssueAsync(
            """ "aka_vcts": ["urn:example:identity"], """,
            CancellationToken.None
        );
        var presentation = await Host.PresentAsync(issued, false, CancellationToken.None);

        var result = await VerifyAsync(
            presentation,
            false,
            null,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(CredentialType, result.CredentialType);
        Assert.Equal(["urn:example:identity"], result.CredentialTypeAliases.ToArray());
        Assert.Null(result.KeyBinding);
        Assert.Null(result.IssuerCertificateSubject);
    }

    [Fact]
    public async Task VerifyAsync_CredentialWithKeyBinding_Verifies()
    {
        var issued = await IssueAsync(string.Empty, CancellationToken.None);
        var presentation = await Host.PresentAsync(issued, true, CancellationToken.None);

        var result = await VerifyAsync(
            presentation,
            true,
            null,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(CredentialType, result.CredentialType);
        Assert.Empty(result.CredentialTypeAliases);
        Assert.NotNull(result.KeyBinding);
        Assert.Equal("John", result.Claims.GetProperty("given_name").GetString());
    }

    [Fact]
    public async Task VerifyAsync_TokenTypeOfTheDraftBeforeDc_FailsWithInvalidTokenType()
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}"}""",
            "vc+sd-jwt",
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            false,
            null,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("""["https://credentials.example/identity"]""")]
    [InlineData("[42]")]
    public async Task VerifyAsync_AliasesThatAreRefused_FailWithInvalidCredentialType(
        string aliases
    )
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}","aka_vcts":{{aliases}}}""",
            JoseTokenTypes.SdJwtVc,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            false,
            null,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(SdJwtVerificationFailureCodes.InvalidCredentialType, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_IntegrityThatIsNotAHashExpression_FailsWithInvalidVctIntegrity()
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}","vct#integrity":"sha256"}""",
            JoseTokenTypes.SdJwtVc,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            false,
            null,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(SdJwtVerificationFailureCodes.InvalidVctIntegrity, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_DocumentThatMatchesTheIntegrity_Verifies()
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}","vct#integrity":"{{Integrity(Document)}}"}""",
            JoseTokenTypes.SdJwtVc,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            false,
            Document,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_DocumentThatDoesNotMatchTheIntegrity_FailsWithVctIntegrityMismatch()
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}","vct#integrity":"{{Integrity(Document)}}"}""",
            JoseTokenTypes.SdJwtVc,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            false,
            OtherDocument,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(SdJwtVerificationFailureCodes.VctIntegrityMismatch, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_DocumentForACredentialWithoutIntegrity_Verifies()
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}"}""",
            JoseTokenTypes.SdJwtVc,
            CancellationToken.None
        );

        var result = await VerifyAsync(
            presentation,
            false,
            OtherDocument,
            SdJwtProfiles.SdJwtVc,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_NoProfile_ExposesNoType()
    {
        var presentation = await SignAsync(
            $$"""{"iss":"https://issuer.example","vct":"{{CredentialType}}","aka_vcts":[]}""",
            JoseTokenTypes.Jwt,
            CancellationToken.None
        );

        var result = await VerifyAsync(presentation, false, null, null, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Null(result.CredentialType);
        Assert.Empty(result.CredentialTypeAliases);
    }

    #endregion
}
