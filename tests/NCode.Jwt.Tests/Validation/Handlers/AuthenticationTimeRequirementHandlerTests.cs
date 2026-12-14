// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1644.
public sealed class AuthenticationTimeRequirementHandlerTests
{
    private static string AuthTimeAgo(TimeSpan age) =>
        $$"""{"auth_time":{{(ValidationContexts.UtcNow - age).ToUnixTimeSeconds()}}}""";

    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var requirement = new AuthenticationTimeRequirement(
            TimeSpan.FromMinutes(10),
            TimeSpan.FromMinutes(1)
        );

        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"alg":"HS256"}""",
            payloadJson
        );

        await new AuthenticationTimeRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsWithinTheMaxAge_Succeeds()
    {
        var context = await HandleAsync(
            AuthTimeAgo(TimeSpan.FromMinutes(5)),
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsPastTheMaxAgeWithinTheClockSkew_Succeeds()
    {
        var context = await HandleAsync(
            AuthTimeAgo(TimeSpan.FromSeconds(630)),
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsPastTheMaxAgeAndTheClockSkew_FailsWithInvalidAuthTime()
    {
        var context = await HandleAsync(
            AuthTimeAgo(TimeSpan.FromMinutes(12)),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsMissing_FailsWithInvalidAuthTime()
    {
        var context = await HandleAsync("""{"sub":"24400320"}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsNotANumericDate_FailsWithInvalidClaim()
    {
        var context = await HandleAsync("""{"auth_time":"yesterday"}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsExactlyTheMaxAgePlusTheClockSkewAgo_Succeeds()
    {
        var context = await HandleAsync(
            AuthTimeAgo(TimeSpan.FromSeconds(660)),
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsOneSecondPastTheMaxAgePlusTheClockSkew_FailsWithInvalidAuthTime()
    {
        var context = await HandleAsync(
            AuthTimeAgo(TimeSpan.FromSeconds(661)),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAuthTimeIsNull_FailsWithInvalidAuthTime()
    {
        var context = await HandleAsync("""{"auth_time":null}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync(AuthTimeAgo(TimeSpan.FromMinutes(5)), cancellationToken)
        );
    }

    #endregion
}
