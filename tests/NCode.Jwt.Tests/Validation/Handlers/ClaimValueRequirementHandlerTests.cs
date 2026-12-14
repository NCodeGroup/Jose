// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

public sealed class ClaimValueRequirementHandlerTests
{
    /// <summary>
    /// The subject the subject requirement accepts.
    /// </summary>
    private const string Subject = "24400320";

    /// <summary>
    /// The audience the audience requirement accepts.
    /// </summary>
    private const string Audience = "https://api.example";

    /// <summary>
    /// Gets a requirement for a single payload <c>sub</c> that fails with <c>invalid_subject</c>.
    /// </summary>
    private static ClaimValueRequirement SubjectRequirement { get; } =
        new(JoseClaimNames.Payload.Sub, usePayload: true, allowCollection: false, [Subject])
        {
            FailureCode = JwtValidationFailureCodes.InvalidSubject,
        };

    /// <summary>
    /// Gets a requirement for a payload <c>aud</c>, a string or an array, that fails with <c>invalid_audience</c>.
    /// </summary>
    private static ClaimValueRequirement AudienceRequirement { get; } =
        new(JoseClaimNames.Payload.Aud, usePayload: true, allowCollection: true, [Audience])
        {
            FailureCode = JwtValidationFailureCodes.InvalidAudience,
        };

    /// <summary>
    /// Gets a requirement for a header <c>kid</c> that fails with the default code, <c>invalid_claim</c>.
    /// </summary>
    private static ClaimValueRequirement KeyIdRequirement { get; } =
        new(JoseClaimNames.Header.Kid, usePayload: false, allowCollection: false, ["hmac-1"]);

    /// <summary>
    /// Runs the handler over a token with the given header and payload.
    /// </summary>
    /// <param name="requirement">The requirement the handler judges.</param>
    /// <param name="headerJson">The JWS protected header as JSON.</param>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The validation context the handler judged.</returns>
    private static async ValueTask<JwtValidationContext> HandleAsync(
        ClaimValueRequirement requirement,
        string headerJson,
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(provider, requirement, headerJson, payloadJson);

        await new ClaimValueRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheValueIsValid_Succeeds()
    {
        var context = await HandleAsync(
            SubjectRequirement,
            """{"alg":"HS256"}""",
            """{"sub":"24400320"}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheValueIsNotValid_FailsWithTheFailureCode()
    {
        var context = await HandleAsync(
            SubjectRequirement,
            """{"alg":"HS256"}""",
            """{"sub":"90125"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsMissing_FailsWithTheFailureCode()
    {
        var context = await HandleAsync(
            SubjectRequirement,
            """{"alg":"HS256"}""",
            """{"iss":"https://server.example.com"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsNull_FailsWithTheFailureCode()
    {
        var context = await HandleAsync(
            SubjectRequirement,
            """{"alg":"HS256"}""",
            """{"sub":null}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenACollectionIsNotAllowed_FailsWithTheFailureCode()
    {
        var context = await HandleAsync(
            SubjectRequirement,
            """{"alg":"HS256"}""",
            """{"sub":["24400320"]}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenACollectionHoldsAValidValue_Succeeds()
    {
        var context = await HandleAsync(
            AudienceRequirement,
            """{"alg":"HS256"}""",
            """{"aud":["https://other.example","https://api.example"]}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Theory]
    [InlineData("""{"aud":["https://other.example"]}""")]
    [InlineData("""{"aud":[]}""")]
    public async Task HandleRequirementAsync_WhenACollectionHoldsNoValidValue_FailsWithTheFailureCode(
        string payloadJson
    )
    {
        var context = await HandleAsync(
            AudienceRequirement,
            """{"alg":"HS256"}""",
            payloadJson,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheHeaderHoldsTheValidValue_Succeeds()
    {
        var context = await HandleAsync(
            KeyIdRequirement,
            """{"alg":"HS256","kid":"hmac-1"}""",
            "{}",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenOnlyThePayloadHoldsAHeaderClaim_FailsWithInvalidClaim()
    {
        var context = await HandleAsync(
            KeyIdRequirement,
            """{"alg":"HS256"}""",
            """{"kid":"hmac-1"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Theory]
    [InlineData("""{"sub":24400320}""", "24400320")]
    [InlineData("""{"sub":true}""", "True")]
    [InlineData("""{"sub":{"id":"24400320"}}""", """{"id":"24400320"}""")]
    public async Task HandleRequirementAsync_WhenTheValueIsNotAStringButItsTextIsValid_FailsWithTheFailureCode(
        string payloadJson,
        string validValue
    )
    {
        var requirement = new ClaimValueRequirement(
            JoseClaimNames.Payload.Sub,
            usePayload: true,
            allowCollection: false,
            [validValue]
        )
        {
            FailureCode = JwtValidationFailureCodes.InvalidSubject,
        };

        var context = await HandleAsync(
            requirement,
            """{"alg":"HS256"}""",
            payloadJson,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, context.FailureCode);
    }

    [Theory]
    [InlineData("""{"aud":[42]}""")]
    [InlineData("""{"aud":["https://api.example",42]}""")]
    public async Task HandleRequirementAsync_WhenACollectionHoldsAValueThatIsNotAString_FailsWithTheFailureCode(
        string payloadJson
    )
    {
        var requirement = new ClaimValueRequirement(
            JoseClaimNames.Payload.Aud,
            usePayload: true,
            allowCollection: true,
            [Audience, "42"]
        )
        {
            FailureCode = JwtValidationFailureCodes.InvalidAudience,
        };

        var context = await HandleAsync(
            requirement,
            """{"alg":"HS256"}""",
            payloadJson,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync(
                SubjectRequirement,
                """{"alg":"HS256"}""",
                """{"sub":"24400320"}""",
                cancellationToken
            )
        );
    }

    #endregion
}
