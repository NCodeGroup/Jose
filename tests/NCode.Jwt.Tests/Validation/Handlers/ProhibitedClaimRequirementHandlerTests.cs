// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Validation;

// See ADR-1643 decision 5 and ADR-1644.
public sealed class ProhibitedClaimRequirementHandlerTests
{
    /// <summary>
    /// Judges a <see cref="ProhibitedClaimRequirement"/> for the <c>nonce</c> claim on a payload.
    /// </summary>
    /// <param name="payloadJson">The JSON of the payload.</param>
    /// <param name="cancellationToken">A token that cancels the judgment.</param>
    /// <returns>The context after the handler judged the requirement.</returns>
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var requirement = new ProhibitedClaimRequirement("nonce");

        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"alg":"HS256"}""",
            payloadJson
        );

        await new ProhibitedClaimRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsAbsent_Succeeds()
    {
        var context = await HandleAsync("""{"sub":"alice"}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Theory]
    [InlineData("""{"nonce":"n-0S6_WzA2Mj"}""")]
    [InlineData("""{"nonce":""}""")]
    [InlineData("""{"nonce":null}""")]
    [InlineData("""{"nonce":{}}""")]
    public async Task HandleRequirementAsync_WhenTheClaimIsPresent_FailsWithProhibitedClaim(
        string payloadJson
    )
    {
        var context = await HandleAsync(payloadJson, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.ProhibitedClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync("""{"sub":"alice"}""", cancellationToken)
        );
    }

    #endregion
}
