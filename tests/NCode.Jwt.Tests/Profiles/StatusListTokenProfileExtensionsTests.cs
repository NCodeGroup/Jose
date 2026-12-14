// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1650 decision 6 and ADR-1651 decision 3.
public sealed class StatusListTokenProfileExtensionsTests
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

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
        Assert.True(
            algorithms.TryGetSignatureAlgorithm(
                AlgorithmCodes.DigitalSignature.HmacSha256,
                out var hs256
            )
        );
        return (key, new JoseSigningCredentials(key, hs256));
    }

    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Sub] = Uri,
            [JoseClaimNames.Payload.StatusList] = new Dictionary<string, object>(
                StringComparer.Ordinal
            )
            {
                [StatusListMemberNames.Bits] = 1,
                [StatusListMemberNames.Lst] = "eNpjAAAAAQAB",
            },
        };

    private static JwtEncodingParameters CreateEncodingParameters(
        JoseSigningCredentials credentials,
        string tokenType,
        string issuer,
        DateTimeOffset? issuedAt,
        DateTimeOffset? expires,
        IReadOnlyDictionary<string, object> claims
    ) =>
        new()
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = credentials,
            Issuer = issuer,
            IssuedAt = issuedAt,
            Expires = expires,
            ExtraPayloadClaims = claims,
        };

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        Func<JoseSigningCredentials, JwtEncodingParameters> createEncodingParameters,
        Func<JwtValidationParameters, JwtValidationParameters> configure,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var encodingParameters = createEncodingParameters(credentials);
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(encodingParameters, cancellationToken);
        var validationParameters = configure(
            new JwtValidationParameters
            {
                ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
            }.UseValidationKeys([key])
        );

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    private static ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        string issuer,
        DateTimeOffset? issuedAt,
        DateTimeOffset? expires,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    ) =>
        IssueAndValidateAsync(
            credentials =>
                CreateEncodingParameters(credentials, tokenType, issuer, issuedAt, expires, claims),
            static parameters => parameters.ValidateStatusListToken(Issuer),
            cancellationToken
        );

    #region ValidateStatusListToken Tests

    [Fact]
    public void ValidateStatusListToken_WhenCalled_AddsTheTypeAndTheStatusListRequirements()
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        };

        parameters.ValidateStatusListToken(Issuer);

        var tokenType = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.StatusListJwt], tokenType.ValidTokenTypes);
        Assert.Single(parameters.Requirements.OfType<StatusListTokenRequirement>());
    }

    [Fact]
    public void ValidateStatusListToken_WhenNoIssuerIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateStatusListToken()
        );

        Assert.Equal("validIssuers", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenAnIssuerIsEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateStatusListToken(Issuer, "")
        );

        Assert.Equal("validIssuers", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateStatusListToken(Issuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheIssuersAreNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();
        IEnumerable<string> validIssuers = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateStatusListToken(validIssuers)
        );

        Assert.Equal("validIssuers", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateStatusListToken(Issuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        };

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateStatusListToken((Action<ValidateTokenLifeTimeOptions>)null!, Issuer)
        );

        Assert.Equal("configureLifetime", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheMaxLifetimeIsNotPositive_ThrowsBeforeAddingARequirement()
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateStatusListToken(
                static options => options.MaxLifetime = TimeSpan.Zero,
                Issuer
            )
        );

        Assert.Equal("configureLifetime", exception.ParamName);
        Assert.StartsWith("The maximum lifetime must be positive.", exception.Message);
        Assert.Empty(parameters.Requirements);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheLifetimeIsConfigured_AddsItWithTheIssuedAtRequired()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateStatusListToken(
            static options =>
            {
                options.RequireExpirationTime = false;
                options.MaxLifetime = TimeSpan.FromHours(1);
                options.RequireNotBefore = true;
                options.RequireIssuedAt = false;
            },
            Issuer
        );

        var lifetime = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.False(lifetime.RequireExpirationTime);
        Assert.Equal(TimeSpan.FromHours(1), lifetime.MaxLifetime);
        Assert.True(lifetime.RequireNotBefore);
        Assert.True(lifetime.RequireIssuedAt);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheCallbackIsGivenAndTheIssuersAreNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();
        IEnumerable<string> validIssuers = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateStatusListToken(static _ => { }, validIssuers)
        );

        Assert.Equal("validIssuers", exception.ParamName);
    }

    [Fact]
    public void ValidateStatusListToken_WhenTheCallbackIsGivenAndTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateStatusListToken(static _ => { }, Issuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheTokenComesFromTheBuilder_IsValid()
    {
        var list = new TokenStatusList(1, 16);
        list.SetStatus(3, TokenStatuses.Invalid);

        var result = await IssueAndValidateAsync(
            credentials =>
                new StatusListTokenBuilder(credentials, Issuer, Uri, list, UtcNow.AddDays(1))
                {
                    IssuedAt = UtcNow,
                }.Build(),
            static parameters => parameters.ValidateStatusListToken(Issuer),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheTypeIsAnother_FailsWithInvalidTokenType()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AccessTokenJwt,
            Issuer,
            UtcNow,
            UtcNow.AddDays(1),
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheIssuerIsAnother_FailsWithInvalidIssuer()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.StatusListJwt,
            "https://other-issuer.example",
            UtcNow,
            UtcNow.AddDays(1),
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheIssuedAtIsMissing_FailsWithInvalidLifetime()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.StatusListJwt,
            Issuer,
            null,
            UtcNow.AddDays(1),
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheExpirationIsMissing_FailsWithInvalidLifetime()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.StatusListJwt,
            Issuer,
            UtcNow,
            null,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheExpirationIsMissingAndNotRequired_IsValid()
    {
        var result = await IssueAndValidateAsync(
            credentials =>
                CreateEncodingParameters(
                    credentials,
                    JoseTokenTypes.StatusListJwt,
                    Issuer,
                    UtcNow,
                    null,
                    CreateClaims()
                ),
            static parameters =>
                parameters.ValidateStatusListToken(
                    static options => options.RequireExpirationTime = false,
                    Issuer
                ),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheSubjectIsMissing_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Sub);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.StatusListJwt,
            Issuer,
            UtcNow,
            UtcNow.AddDays(1),
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateStatusListToken_WhenTheStatusListIsMissing_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.StatusList);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.StatusListJwt,
            Issuer,
            UtcNow,
            UtcNow.AddDays(1),
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    #endregion
}
