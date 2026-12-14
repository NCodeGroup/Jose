// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1645 decision 2.
public sealed class TokenTypeRequirementHandlerTests
{
    private static async ValueTask<JwtValidationContext> HandleAsync(
        TokenTypeRequirement requirement,
        string headerJson,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(provider, requirement, headerJson, "{}");

        await new TokenTypeRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTypeMatches_Succeeds()
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt]);

        var context = await HandleAsync(
            requirement,
            """{"alg":"HS256","typ":"JWT"}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Theory]
    [InlineData("""{"alg":"HS256","typ":"jwt"}""")]
    [InlineData("""{"alg":"HS256","typ":"application/jwt"}""")]
    [InlineData("""{"alg":"HS256","typ":"Application/JWT"}""")]
    public async Task HandleRequirementAsync_WhenTheTypeIsTheSameMediaType_Succeeds(
        string headerJson
    )
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt]);

        var context = await HandleAsync(requirement, headerJson, CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTypeIsMissing_FailsWithInvalidTokenType()
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt]);

        var context = await HandleAsync(requirement, """{"alg":"HS256"}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTypeIsMissingAndNotRequired_Succeeds()
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt])
        {
            RequireTokenType = false,
        };

        var context = await HandleAsync(requirement, """{"alg":"HS256"}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAnotherTypeIsPresentAndNotRequired_FailsWithInvalidTokenType()
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt])
        {
            RequireTokenType = false,
        };

        var context = await HandleAsync(
            requirement,
            """{"alg":"HS256","typ":"logout+jwt"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, context.FailureCode);
    }

    [Theory]
    [InlineData("""{"alg":"HS256","typ":42}""")]
    [InlineData("""{"alg":"HS256","typ":null}""")]
    [InlineData("""{"alg":"HS256","typ":""}""")]
    [InlineData("""{"alg":"HS256","typ":["JWT"]}""")]
    public async Task HandleRequirementAsync_WhenTheTypeIsNotANonEmptyStringAndNotRequired_FailsWithInvalidTokenType(
        string headerJson
    )
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt])
        {
            RequireTokenType = false,
        };

        var context = await HandleAsync(requirement, headerJson, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.Jwt]);
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync(requirement, """{"alg":"HS256","typ":"JWT"}""", cancellationToken)
        );
    }

    #endregion
}
