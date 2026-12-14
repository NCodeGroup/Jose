// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1643 decision 5 and ADR-1644.
public sealed class SecurityEventsRequirementHandlerTests
{
    /// <summary>
    /// Judges a payload against a requirement of the back-channel logout event.
    /// </summary>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="requiredEventTypes">The event types the requirement names.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation context the handler judged.</returns>
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        string[] requiredEventTypes,
        CancellationToken cancellationToken
    )
    {
        var requirement = new SecurityEventsRequirement(requiredEventTypes);

        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"alg":"HS256"}""",
            payloadJson
        );

        await new SecurityEventsRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenNoTypeIsRequiredAndTheTokenHoldsAnEvent_Succeeds()
    {
        var context = await HandleAsync(
            """{"events":{"urn:example:event:a":{}}}""",
            [],
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheLogoutEventIsBesideAnother_Succeeds()
    {
        var context = await HandleAsync(
            """{"events":{"http://schemas.openid.net/event/backchannel-logout":{},"urn:example:event:a":{"x":1}}}""",
            [SecurityEventTypes.BackChannelLogout],
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Theory]
    [InlineData("""{"sub":"alice"}""")]
    [InlineData("""{"events":{}}""")]
    [InlineData("""{"events":null}""")]
    [InlineData("""{"events":"x"}""")]
    [InlineData("""{"events":{"urn:example:event:a":"x"}}""")]
    [InlineData("""{"events":{"urn:example:event:a":{},"urn:example:event:a":{}}}""")]
    public async Task HandleRequirementAsync_WhenTheEventsAreInvalid_FailsWithInvalidEvents(
        string payloadJson
    )
    {
        var context = await HandleAsync(payloadJson, [], CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheRequiredEventIsAbsent_FailsWithInvalidEvents()
    {
        var context = await HandleAsync(
            """{"events":{"urn:example:event:a":{}}}""",
            [SecurityEventTypes.BackChannelLogout],
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync("""{"events":{"urn:example:event:a":{}}}""", [], cancellationToken)
        );
    }

    #endregion
}
