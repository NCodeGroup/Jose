// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1641 decision 3.
public sealed class TrustedAudienceRequirementHandlerTests
{
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var requirement = new TrustedAudienceRequirement(["s6BhdRkqt3", "https://api.example"]);

        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"alg":"HS256"}""",
            payloadJson
        );

        await new TrustedAudienceRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAudienceIsATrustedString_Succeeds()
    {
        var context = await HandleAsync("""{"aud":"s6BhdRkqt3"}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenEveryAudienceIsTrusted_Succeeds()
    {
        var context = await HandleAsync(
            """{"aud":["s6BhdRkqt3","https://api.example"]}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAnAudienceIsNotTrusted_FailsWithInvalidAudience()
    {
        var context = await HandleAsync(
            """{"aud":["s6BhdRkqt3","https://other.example"]}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAnAudienceIsNotAString_FailsWithInvalidAudience()
    {
        var context = await HandleAsync("""{"aud":["s6BhdRkqt3",42]}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAudienceIsMissing_FailsWithInvalidAudience()
    {
        var context = await HandleAsync("""{"sub":"24400320"}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync("""{"aud":"s6BhdRkqt3"}""", cancellationToken)
        );
    }

    #endregion
}
