// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1643 decision 5 and ADR-1644.
public sealed class RequiredClaimRequirementHandlerTests
{
    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private static ServiceProvider CreateProvider()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return serviceCollection.BuildServiceProvider();
    }

    private static (SecretKey Key, JoseSigningCredentials Credentials) CreateSigning(
        ServiceProvider provider
    )
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        return (key, new JoseSigningCredentials(key, hs256));
    }

    private static ValueTask<string> IssueAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        IEnumerable<Claim> claims,
        CancellationToken cancellationToken
    )
    {
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = credentials,
            IssuedAt = UtcNow,
            Expires = UtcNow.AddMinutes(5),
            SubjectClaims = claims,
        };
        return provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(parameters, cancellationToken);
    }

    private static async ValueTask<JwtValidationContext> HandleAsync(
        RequiredClaimRequirement requirement,
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, [], cancellationToken);
        var joseToken = provider.GetRequiredService<IJoseSerializer>().Parse(token);
        var decodedJwt = new DecodedJwt(joseToken, JsonElement.Parse(payloadJson), key);
        var context = new JwtValidationContext(
            key,
            decodedJwt,
            [requirement],
            new PropertyBagDictionary(),
            provider,
            new FakeTimeProvider(UtcNow)
        );

        await new RequiredClaimRequirementHandler().HandleAsync(context, cancellationToken);

        return context;
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimHasTheRequiredKind_Succeeds()
    {
        var requirement = new RequiredClaimRequirement("sub") { ValueKind = JsonValueKind.String };

        var context = await HandleAsync(requirement, """{"sub":"alice"}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenNoKindIsRequired_SucceedsForANumber()
    {
        var requirement = new RequiredClaimRequirement("sub");

        var context = await HandleAsync(requirement, """{"sub":42}""", CancellationToken.None);

        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsAbsent_FailsWithMissingRequiredClaim()
    {
        var requirement = new RequiredClaimRequirement("sub");

        var context = await HandleAsync(
            requirement,
            """{"iss":"https://issuer.example"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsNull_FailsWithMissingRequiredClaim()
    {
        var requirement = new RequiredClaimRequirement("sub");

        var context = await HandleAsync(requirement, """{"sub":null}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsAnEmptyString_FailsWithMissingRequiredClaim()
    {
        var requirement = new RequiredClaimRequirement("sub");

        var context = await HandleAsync(requirement, """{"sub":""}""", CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimHasAnotherKind_FailsWithInvalidClaim()
    {
        var requirement = new RequiredClaimRequirement("token_introspection")
        {
            ValueKind = JsonValueKind.Object,
        };

        var context = await HandleAsync(
            requirement,
            """{"token_introspection":"active"}""",
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenRegisteredByAddJwtLibrary_JudgesTheRequirement()
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            [new Claim("sub", "alice")],
            CancellationToken.None
        );
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .AddRequirement(new RequiredClaimRequirement("sub"));

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    #endregion
}
