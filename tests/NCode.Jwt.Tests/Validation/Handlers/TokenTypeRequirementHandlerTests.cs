// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;

namespace NCode.Jwt.Validation;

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

    #endregion
}
