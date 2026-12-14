// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1641 decision 3.
public sealed class AuthorizedPartyRequirementHandlerTests
{
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var requirement = new AuthorizedPartyRequirement("s6BhdRkqt3");

        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"alg":"HS256"}""",
            payloadJson
        );

        await new AuthorizedPartyRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenHasNoAzp_Succeeds()
    {
        var context = await HandleAsync("""{"aud":"s6BhdRkqt3"}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAzpIsTheClient_Succeeds()
    {
        var context = await HandleAsync("""{"azp":"s6BhdRkqt3"}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAzpIsAnother_FailsWithInvalidAuthorizedParty()
    {
        var context = await HandleAsync("""{"azp":"other-client"}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthorizedParty, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAzpIsNotAString_FailsWithInvalidClaim()
    {
        var context = await HandleAsync("""{"azp":["s6BhdRkqt3"]}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAzpIsNull_FailsWithInvalidClaim()
    {
        var context = await HandleAsync("""{"azp":null}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync("""{"azp":"s6BhdRkqt3"}""", cancellationToken)
        );
    }

    #endregion
}
