// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;

namespace NCode.Jwt.Validation;

// See ADR-1644.
public sealed class TokenHashRequirementHandlerTests
{
    private const string AccessToken = "jHkWEdUXMU1BwAsC4vtUsZwnNg";

    // The expected token hash of a value: the left half of the hash that CryptographicOperations.HashData computes,
    // base64url-encoded, as OpenID Connect Core 1.0 §3.1.3.6 defines it, computed apart from TokenHash, the code under
    // test. HandleRequirementAsync_WhenTheHashIsTheSpecificationsExample_Succeeds pins the rule to the specification's
    // own examples.
    private static string ComputeHash(string hashAlgorithm, string value)
    {
        var hash = CryptographicOperations.HashData(
            new HashAlgorithmName(hashAlgorithm),
            SecureEncoding.UTF8.GetBytes(value)
        );
        return BinaryTextEncoding.EncodeToString(
            hash.AsSpan(0, hash.Length / 2),
            BinaryTextFormat.Base64UrlStrict
        );
    }

    private static async ValueTask<JwtValidationContext> HandleAsync(
        TokenHashRequirement requirement,
        string algorithm,
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            $$"""{"alg":"{{algorithm}}"}""",
            payloadJson
        );

        var handler = new TokenHashRequirementHandler(
            provider.GetRequiredService<IAlgorithmCollectionProvider>()
        );
        await handler.HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Theory]
    [InlineData("HS256", "SHA256", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("HS256", "SHA256", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    [InlineData("RS384", "SHA384", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("RS384", "SHA384", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    [InlineData("PS512", "SHA512", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("PS512", "SHA512", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    [InlineData("ES256", "SHA256", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("ES256", "SHA256", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    public async Task HandleRequirementAsync_WhenTheHashMatches_Succeeds(
        string algorithm,
        string hashAlgorithm,
        string claimName,
        string failureCode
    )
    {
        var hash = ComputeHash(hashAlgorithm, AccessToken);
        var requirement = new TokenHashRequirement(claimName, AccessToken, failureCode);

        var context = await HandleAsync(
            requirement,
            algorithm,
            $$"""{"{{claimName}}":"{{hash}}"}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Theory]
    [InlineData("HS256", "SHA256", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("HS256", "SHA256", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    [InlineData("RS384", "SHA384", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("RS384", "SHA384", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    [InlineData("PS512", "SHA512", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("PS512", "SHA512", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    [InlineData("ES256", "SHA256", "at_hash", JwtValidationFailureCodes.InvalidAccessTokenHash)]
    [InlineData("ES256", "SHA256", "c_hash", JwtValidationFailureCodes.InvalidCodeHash)]
    public async Task HandleRequirementAsync_WhenTheHashIsOfAnotherValue_FailsWithTheRequirementsCode(
        string algorithm,
        string hashAlgorithm,
        string claimName,
        string failureCode
    )
    {
        var hash = ComputeHash(hashAlgorithm, "another-value");
        var requirement = new TokenHashRequirement(claimName, AccessToken, failureCode);

        var context = await HandleAsync(
            requirement,
            algorithm,
            $$"""{"{{claimName}}":"{{hash}}"}""",
            CancellationToken.None
        );

        Assert.Equal(failureCode, context.FailureCode);
    }

    [MlDsaFact]
    public async Task HandleRequirementAsync_WhenTheAlgorithmIsMlDsaAndTheHashMatches_Succeeds()
    {
        var hash = ComputeHash("SHA384", AccessToken);
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );

        var context = await HandleAsync(
            requirement,
            "ML-DSA-65",
            $$"""{"at_hash":"{{hash}}"}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [MlDsaFact]
    public async Task HandleRequirementAsync_WhenTheAlgorithmIsMlDsaAndTheHashIsOfAnotherValue_FailsWithTheRequirementsCode()
    {
        var hash = ComputeHash("SHA384", "another-value");
        var requirement = new TokenHashRequirement(
            "c_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidCodeHash
        );

        var context = await HandleAsync(
            requirement,
            "ML-DSA-65",
            $$"""{"c_hash":"{{hash}}"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCodeHash, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsMissingAndNotRequired_Succeeds()
    {
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        )
        {
            RequireClaim = false,
        };

        var context = await HandleAsync(
            requirement,
            "HS256",
            """{"sub":"24400320"}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsMissingAndRequired_FailsWithTheRequirementsCode()
    {
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        )
        {
            RequireClaim = true,
        };

        var context = await HandleAsync(
            requirement,
            "HS256",
            """{"sub":"24400320"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAccessTokenHash, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsNotAString_FailsWithInvalidClaim()
    {
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );

        var context = await HandleAsync(
            requirement,
            "HS256",
            """{"at_hash":42}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HandleRequirementAsync_WhenTheClaimIsNull_FailsWithInvalidClaim(
        bool requireClaim
    )
    {
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        )
        {
            RequireClaim = requireClaim,
        };

        var context = await HandleAsync(
            requirement,
            "HS256",
            """{"at_hash":null}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAlgorithmIsNotRegistered_FailsWithTheRequirementsCode()
    {
        var hash = ComputeHash("SHA256", AccessToken);
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );

        var context = await HandleAsync(
            requirement,
            "XS256",
            $$"""{"at_hash":"{{hash}}"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAccessTokenHash, context.FailureCode);
    }

    // OpenID Connect Core 1.0 incorporating errata set 2, Appendix A.3 (the at_hash of the access token) and A.4 (the
    // c_hash of the code), both under RS256.
    [Theory]
    [InlineData(
        "at_hash",
        "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y",
        "77QmUPtjPfzWtF2AnpK9RQ",
        JwtValidationFailureCodes.InvalidAccessTokenHash
    )]
    [InlineData(
        "c_hash",
        "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk",
        "LDktKdoQak3Pk0cnXxCltA",
        JwtValidationFailureCodes.InvalidCodeHash
    )]
    public async Task HandleRequirementAsync_WhenTheHashIsTheSpecificationsExample_Succeeds(
        string claimName,
        string value,
        string tokenHash,
        string failureCode
    )
    {
        var requirement = new TokenHashRequirement(claimName, value, failureCode);

        var context = await HandleAsync(
            requirement,
            "RS256",
            $$"""{"{{claimName}}":"{{tokenHash}}"}""",
            CancellationToken.None
        );

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenHasNoAlgorithm_FailsWithTheRequirementsCode()
    {
        var hash = ComputeHash("SHA256", AccessToken);
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );
        await using var provider = ValidationContexts.CreateProvider();
        var context = ValidationContexts.Create(
            provider,
            requirement,
            """{"typ":"JWT"}""",
            $$"""{"at_hash":"{{hash}}"}"""
        );
        var handler = new TokenHashRequirementHandler(
            provider.GetRequiredService<IAlgorithmCollectionProvider>()
        );

        await handler.HandleAsync(context, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAccessTokenHash, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenCancelled_ThrowsOperationCanceledException()
    {
        var hash = ComputeHash("SHA256", AccessToken);
        var requirement = new TokenHashRequirement(
            "at_hash",
            AccessToken,
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );
        var cancellationToken = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync(
                requirement,
                "HS256",
                $$"""{"at_hash":"{{hash}}"}""",
                cancellationToken
            )
        );
    }

    #endregion
}
