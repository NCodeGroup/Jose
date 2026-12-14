// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1652 decision 4 and ADR-1664.
public sealed class X509ChainIssuerRequirementHandlerTests
{
    private const string IssuerUri = "https://issuer.example/vc";

    /// <summary>
    /// Gets the names of an end-entity certificate with two URI Subject Alternative Names.
    /// </summary>
    private static X509ChainIssuer Issuer { get; } =
        new("CN=Test Issuer", ["https://issuer.example/other", IssuerUri]);

    /// <summary>
    /// Judges a payload against the requirement, with the certificate's names in the property bag when they are given.
    /// </summary>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="issuer">The certificate's names to record, or <see langword="null"/> to record none.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation context the handler judged.</returns>
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        X509ChainIssuer? issuer,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            new X509ChainIssuerRequirement(),
            """{"alg":"ES256"}""",
            payloadJson
        );
        if (issuer is not null)
            context.PropertyBag.SetValue(X509ChainIssuer.PropertyKey, issuer);

        await new X509ChainIssuerRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenIssIsAUriNameOfTheCertificate_Succeeds()
    {
        var context = await HandleAsync(
            $$"""{"iss":"{{IssuerUri}}"}""",
            Issuer,
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenHasNoIss_Succeeds()
    {
        var context = await HandleAsync("""{"sub":"alice"}""", Issuer, CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    // The comparison is ordinal, so a trailing slash or another case is another name, and the certificate's subject
    // is no URI name; an 'iss' that isn't a string is never bound.
    [Theory]
    [InlineData("""{"iss":"https://issuer.example/vc/"}""")]
    [InlineData("""{"iss":"HTTPS://ISSUER.EXAMPLE/vc"}""")]
    [InlineData("""{"iss":"CN=Test Issuer"}""")]
    [InlineData("""{"iss":42}""")]
    [InlineData("""{"iss":null}""")]
    [InlineData("""{"iss":["https://issuer.example/vc"]}""")]
    public async Task HandleRequirementAsync_WhenIssIsNotAUriNameOfTheCertificate_FailsWithInvalidIssuer(
        string payloadJson
    )
    {
        var context = await HandleAsync(payloadJson, Issuer, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheCertificateHasNoUriName_FailsWithInvalidIssuer()
    {
        var issuer = new X509ChainIssuer("CN=Test Issuer", []);

        var context = await HandleAsync(
            $$"""{"iss":"{{IssuerUri}}"}""",
            issuer,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenNoCertificateIsRecorded_FailsWithInvalidCertificate()
    {
        var context = await HandleAsync(
            $$"""{"iss":"{{IssuerUri}}"}""",
            null,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync("""{"sub":"alice"}""", Issuer, cancellationToken)
        );
    }

    #endregion
}
