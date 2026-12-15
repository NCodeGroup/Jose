// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643 decision 6.
public sealed class IntrospectionResponseBuilderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "https://api.example";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the responses at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the members of an active introspection response with a scope.
    /// </summary>
    /// <returns>The members, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateResponse() =>
        new(StringComparer.Ordinal) { ["active"] = true, ["scope"] = "orders.read" };

    /// <summary>
    /// Signs the response a builder builds from <paramref name="tokenIntrospection"/> with a new key from
    /// <paramref name="provider"/>, and validates it with the introspection response profile.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory, the encoder and the validator.</param>
    /// <param name="tokenIntrospection">The members of the <c>token_introspection</c> claim.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        ServiceProvider provider,
        IReadOnlyDictionary<string, object> tokenIntrospection,
        CancellationToken cancellationToken
    )
    {
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            tokenIntrospection
        );
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(builder.Build(), cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateIntrospectionResponse(Issuer, Audience);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region Constructor Tests

    [Fact]
    public async Task Constructor_WhenTheResponseHasNoActiveMember_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["scope"] = "orders.read",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnInactiveResponseHoldsAnotherMember_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["active"] = false,
            ["scope"] = "orders.read",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheActiveMemberIsNotABoolean_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["active"] = "true",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheResponseIsNull_ThrowsArgumentNullException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, null!)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheSigningCredentialsAreNull_ThrowsArgumentNullException()
    {
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new IntrospectionResponseBuilder(null!, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, "", Audience, UtcNow, response)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, default, UtcNow, response)
        );

        Assert.Equal("audience", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var response = CreateResponse();
        var audience = new StringValues([Audience, ""]);

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, audience, UtcNow, response)
        );

        Assert.Equal("audience", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheIntrospectionTypeAndNoLifetime()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        ).Build();

        Assert.Equal(JoseTokenTypes.TokenIntrospectionJwt, parameters.TokenType);
        Assert.False(parameters.EnsureTokenLifetime);
        Assert.Null(parameters.Expires);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.TokenIntrospection)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Nbf)]
    public async Task Build_WhenAnExtraClaimIsOneTheResponseMustNotHold_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which an introspection response must not hold.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAnExtraClaimIsAnother_WritesIt()
    {
        const string claimName = "https://issuer.example/tenant";
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "tenant-1" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("tenant-1", parameters.ExtraPayloadClaims[claimName]);
        Assert.True(
            parameters.ExtraPayloadClaims.ContainsKey(JoseClaimNames.Payload.TokenIntrospection)
        );
    }

    [Fact]
    public async Task Build_WhenTheResponseIsEncoded_ValidatesUnderTheIntrospectionResponseProfile()
    {
        await using var provider = ValidationContexts.CreateProvider();

        var result = await IssueAndValidateAsync(
            provider,
            CreateResponse(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenTheResponseIsEncoded_WritesTheResponseAsAJsonObject()
    {
        await using var provider = ValidationContexts.CreateProvider();

        var result = await IssueAndValidateAsync(
            provider,
            CreateResponse(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.True(
            result.DecodedJwt.Payload.TryGetProperty("token_introspection", out var response)
        );
        Assert.Equal(JsonValueKind.Object, response.ValueKind);
        Assert.True(response.TryGetProperty("active", out var active));
        Assert.Equal(JsonValueKind.True, active.ValueKind);
        Assert.True(response.TryGetProperty("scope", out var scope));
        Assert.Equal("orders.read", scope.GetString());
    }

    [Fact]
    public async Task Build_WhenTheResponseIsEncoded_WritesNoExp()
    {
        await using var provider = ValidationContexts.CreateProvider();

        var result = await IssueAndValidateAsync(
            provider,
            CreateResponse(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.False(result.DecodedJwt.Payload.TryGetProperty("exp", out _));
    }

    [Fact]
    public async Task Build_WhenTheResponseIsInactive_WritesOnlyAnActiveMemberThatIsFalse()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["active"] = false,
        };

        var result = await IssueAndValidateAsync(provider, response, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.True(
            result.DecodedJwt.Payload.TryGetProperty("token_introspection", out var introspection)
        );
        var member = Assert.Single(introspection.EnumerateObject());
        Assert.Equal("active", member.Name);
        Assert.Equal(JsonValueKind.False, member.Value.ValueKind);
    }

    #endregion
}
