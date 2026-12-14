// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1643 decision 5 and ADR-1644.
public sealed class AnyRequiredClaimRequirementHandlerTests
{
    /// <summary>
    /// Judges a payload against a requirement of the <c>sub</c> or the <c>sid</c> claim.
    /// </summary>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="valueKind">The JSON kind the requirement sets, or <see langword="null"/> for any.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation context the handler judged.</returns>
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string payloadJson,
        JsonValueKind? valueKind,
        CancellationToken cancellationToken
    )
    {
        var requirement = new AnyRequiredClaimRequirement(["sub", "sid"]) { ValueKind = valueKind };

        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"alg":"HS256"}""",
            payloadJson
        );

        await new AnyRequiredClaimRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Theory]
    [InlineData("""{"sub":"alice"}""")]
    [InlineData("""{"sid":"08a5019c-17e1-4977-8f42-65a12843ea02"}""")]
    [InlineData("""{"sub":"alice","sid":"08a5019c-17e1-4977-8f42-65a12843ea02"}""")]
    public async Task HandleRequirementAsync_WhenTheTokenCarriesAClaim_Succeeds(string payloadJson)
    {
        var context = await HandleAsync(payloadJson, JsonValueKind.String, CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenCarriesNone_FailsWithMissingRequiredClaim()
    {
        var context = await HandleAsync(
            """{"iss":"https://server.example.com"}""",
            JsonValueKind.String,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, context.FailureCode);
    }

    [Theory]
    [InlineData("""{"sub":42}""")]
    [InlineData("""{"sid":["x"]}""")]
    [InlineData("""{"sub":"a","sid":42}""")]
    [InlineData("""{"sub":null,"sid":"x"}""")]
    [InlineData("""{"sub":"","sid":"x"}""")]
    public async Task HandleRequirementAsync_WhenAClaimTheTokenCarriesIsInvalid_FailsWithInvalidClaim(
        string payloadJson
    )
    {
        var context = await HandleAsync(payloadJson, JsonValueKind.String, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenNoKindIsSetAndTheClaimIsANumber_Succeeds()
    {
        var context = await HandleAsync("""{"sub":42}""", null, CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync("""{"sub":"alice"}""", JsonValueKind.String, cancellationToken)
        );
    }

    #endregion
}
