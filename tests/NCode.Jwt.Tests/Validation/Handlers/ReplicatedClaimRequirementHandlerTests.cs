// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1710.
public sealed class ReplicatedClaimRequirementHandlerTests
{
    private const string SignatureHeaderJson = """{"alg":"RS256"}""";

    private const string PayloadJson =
        """{"iss":"https://issuer.example","sub":"alice","aud":["https://rp.example","https://api.example"]}""";

    /// <summary>
    /// Judges a token against a requirement for a claim, with the JWE header that encloses it when one is given.
    /// </summary>
    /// <param name="claimName">The name of the claim the requirement checks.</param>
    /// <param name="encryptionHeaderJson">The JWE header as JSON, or <see langword="null"/> for a token that isn't
    /// encrypted.</param>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation context the handler judged.</returns>
    private static async ValueTask<JwtValidationContext> HandleAsync(
        string claimName,
        string? encryptionHeaderJson,
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            new ReplicatedClaimRequirement(claimName),
            SignatureHeaderJson,
            payloadJson,
            encryptionHeaderJson
        );

        await new ReplicatedClaimRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenIsNotEncrypted_Succeeds()
    {
        var context = await HandleAsync(
            JoseClaimNames.Payload.Iss,
            null,
            PayloadJson,
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheJweHeaderDoesNotReplicateTheClaim_Succeeds()
    {
        var context = await HandleAsync(
            JoseClaimNames.Payload.Iss,
            """{"alg":"RSA-OAEP-256","enc":"A128CBC-HS256","cty":"JWT"}""",
            PayloadJson,
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    // A replica is identical when its JSON value equals the claim's, an array's elements in the same order.
    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss, """{"cty":"JWT","iss":"https://issuer.example"}""")]
    [InlineData(JoseClaimNames.Payload.Sub, """{"cty":"JWT","sub":"alice"}""")]
    [InlineData(
        JoseClaimNames.Payload.Aud,
        """{"cty":"JWT","aud":["https://rp.example","https://api.example"]}"""
    )]
    public async Task HandleRequirementAsync_WhenTheReplicaIsIdentical_Succeeds(
        string claimName,
        string encryptionHeaderJson
    )
    {
        var context = await HandleAsync(
            claimName,
            encryptionHeaderJson,
            PayloadJson,
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    // RFC 7519 §5.3 asks for identical values, so a replica that differs in any way fails, as does one of a claim the
    // payload lacks.
    [Theory]
    [InlineData(
        JoseClaimNames.Payload.Iss,
        """{"cty":"JWT","iss":"https://attacker.example"}""",
        PayloadJson
    )]
    [InlineData(
        JoseClaimNames.Payload.Iss,
        """{"cty":"JWT","iss":"https://issuer.example/"}""",
        PayloadJson
    )]
    [InlineData(
        JoseClaimNames.Payload.Iss,
        """{"cty":"JWT","iss":"HTTPS://ISSUER.EXAMPLE"}""",
        PayloadJson
    )]
    [InlineData(
        JoseClaimNames.Payload.Iss,
        """{"cty":"JWT","iss":["https://issuer.example"]}""",
        PayloadJson
    )]
    [InlineData(JoseClaimNames.Payload.Iss, """{"cty":"JWT","iss":null}""", PayloadJson)]
    [InlineData(
        JoseClaimNames.Payload.Iss,
        """{"cty":"JWT","iss":"https://issuer.example"}""",
        """{"sub":"alice"}"""
    )]
    [InlineData(JoseClaimNames.Payload.Sub, """{"cty":"JWT","sub":"mallory"}""", PayloadJson)]
    [InlineData(
        JoseClaimNames.Payload.Aud,
        """{"cty":"JWT","aud":"https://rp.example"}""",
        PayloadJson
    )]
    [InlineData(
        JoseClaimNames.Payload.Aud,
        """{"cty":"JWT","aud":["https://api.example","https://rp.example"]}""",
        PayloadJson
    )]
    public async Task HandleRequirementAsync_WhenTheReplicaIsNotIdentical_FailsWithInvalidReplicatedClaim(
        string claimName,
        string encryptionHeaderJson,
        string payloadJson
    )
    {
        var context = await HandleAsync(
            claimName,
            encryptionHeaderJson,
            payloadJson,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidReplicatedClaim, context.FailureCode);
        var reason = Assert.Single(context.FailureReasons);
        Assert.Contains($"'{claimName}'", reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAnotherClaimIsNotIdentical_Succeeds()
    {
        var context = await HandleAsync(
            JoseClaimNames.Payload.Sub,
            """{"cty":"JWT","iss":"https://attacker.example","sub":"alice"}""",
            PayloadJson,
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync(JoseClaimNames.Payload.Iss, null, PayloadJson, cancellationToken)
        );
    }

    #endregion
}
