// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641 decision 3, ADR-1643, ADR-1644 and ADR-1645.
public sealed class IdTokenProfileExtensionsTests
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";
    private const string OtherAudience = "https://api.example";
    private const string Nonce = "n-0S6_WzA2Mj";
    private const string Acr = "urn:mace:incommon:iap:silver";
    private const string AccessToken = "jHkWEdUXMU1BwAsC4vtUsZwnNg";
    private const string Code = "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk";

    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    public static TheoryData<Action<ValidateIdTokenOptions>> InvalidOptions =>
        new()
        {
            static options => options.Nonce = "",
            static options => options.MaxAge = TimeSpan.FromMinutes(-1),
            static options => options.AcceptedAcrValues = [],
            static options => options.TrustedAudiences = [""],
            static options => options.AccessToken = "",
            static options => options.RequireAccessTokenHash = true,
            static options => options.AuthorizationCode = "",
            static options => options.RequireCodeHash = true,
        };

    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            ["iss"] = Issuer,
            ["sub"] = "24400320",
            ["aud"] = ClientId,
            ["exp"] = UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
            ["iat"] = UtcNow.ToUnixTimeSeconds(),
        };

    private static string ComputeHash(string value)
    {
        var hash = SHA256.HashData(SecureEncoding.UTF8.GetBytes(value));
        return BinaryTextEncoding.EncodeToString(
            hash.AsSpan(0, hash.Length / 2),
            BinaryTextFormat.Base64UrlStrict
        );
    }

    private static ValueTask<JwtValidationResult> IssueAndValidateAsync(
        IReadOnlyDictionary<string, object> claims,
        Action<ValidateIdTokenOptions> configureOptions,
        CancellationToken cancellationToken
    ) =>
        IssueAndValidateAsync(
            "HS256",
            JoseTokenTypes.Jwt,
            claims,
            configureOptions,
            cancellationToken
        );

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string signatureAlgorithm,
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        Action<ValidateIdTokenOptions> configureOptions,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(64)
            );
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(signatureAlgorithm, out var algorithm));
        var encodingParameters = new JwtEncodingParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = new JoseSigningCredentials(key, algorithm),
            ExtraPayloadClaims = claims,
        };
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(encodingParameters, cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIdToken(Issuer, ClientId, configureOptions);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region ValidateIdToken Tests

    [Fact]
    public void ValidateIdToken_WhenCalled_AcceptsAnUntypedOrJwtToken()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        parameters.ValidateIdToken(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.Jwt], requirement.ValidTokenTypes);
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateIdToken_WhenCalled_CapturesTheClockSkew()
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
            ClockSkew = TimeSpan.FromMinutes(1),
        };

        parameters.ValidateIdToken(Issuer, ClientId, static options =>
            options.MaxAge = TimeSpan.FromMinutes(10)
        );

        var lifetime = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        var authenticationTime = Assert.Single(
            parameters.Requirements.OfType<AuthenticationTimeRequirement>()
        );
        Assert.Equal(TimeSpan.FromMinutes(1), lifetime.ClockSkew);
        Assert.Equal(TimeSpan.FromMinutes(1), authenticationTime.ClockSkew);
    }

    [Fact]
    public void ValidateIdToken_WhenNoOptionIsSet_AddsNoOptionalRequirement()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        parameters.ValidateIdToken(Issuer, ClientId);

        Assert.Equal(7, parameters.Requirements.Count);
    }

    [Theory]
    [InlineData("", ClientId, "issuer")]
    [InlineData(Issuer, "", "clientId")]
    public void ValidateIdToken_WhenTheIssuerOrClientIdIsEmpty_ThrowsArgumentException(
        string issuer,
        string clientId,
        string paramName
    )
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIdToken(issuer, clientId)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public void ValidateIdToken_WhenTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIdToken(issuer!, clientId!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateIdToken_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIdToken(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateIdToken_WhenTheOptionsActionIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIdToken(Issuer, ClientId, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public void ValidateIdToken_WhenTheOptionsAreGivenAndTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIdToken(issuer!, clientId!, static _ => { })
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateIdToken_WhenTheOptionsAreGivenAndTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIdToken(Issuer, ClientId, static _ => { })
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateIdToken_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIdToken(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [MemberData(nameof(InvalidOptions))]
    public void ValidateIdToken_WhenAnOptionIsInvalid_ThrowsArgumentException(
        Action<ValidateIdTokenOptions> configureOptions
    )
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIdToken(Issuer, ClientId, configureOptions)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void ValidateIdToken_WhenAnAcceptedAcrValueIsNullOrEmpty_ThrowsArgumentException(
        string? acrValue
    )
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIdToken(Issuer, ClientId, options =>
                options.AcceptedAcrValues = [Acr, acrValue!]
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
        Assert.StartsWith(
            "An accepted acr value is null or empty.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ValidateIdToken_WhenTheAcceptedAcrValuesEmptyAfterOneRead_AcceptsTheValuesOfThatRead()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };
        var acrValues = new EmptiedAfterOneReadCollection(Acr);

        parameters.ValidateIdToken(Issuer, ClientId, options =>
            options.AcceptedAcrValues = acrValues
        );

        var acr = Assert.Single(
            parameters.Requirements.OfType<ClaimValueRequirement>(),
            requirement => requirement.ClaimName == JoseClaimNames.Payload.Acr
        );
        Assert.Equal([Acr], acr.ValidValues);
    }

    [Fact]
    public void ValidateIdToken_WhenTheTrustedAudiencesEmptyAfterOneRead_TrustsTheAudiencesOfThatRead()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };
        var audiences = new EmptiedAfterOneReadCollection(OtherAudience);

        parameters.ValidateIdToken(Issuer, ClientId, options =>
            options.TrustedAudiences = audiences
        );

        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ClientId, OtherAudience], trusted.TrustedAudiences);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheTokenMeetsEveryRule_IsValid()
    {
        var claims = CreateClaims();
        claims["aud"] = new[] { ClientId, OtherAudience };
        claims["azp"] = ClientId;
        claims["nonce"] = Nonce;
        claims["auth_time"] = UtcNow.AddMinutes(-5).ToUnixTimeSeconds();
        claims["acr"] = Acr;
        claims["at_hash"] = ComputeHash(AccessToken);
        claims["c_hash"] = ComputeHash(Code);

        var result = await IssueAndValidateAsync(
            claims,
            static options =>
            {
                options.Nonce = Nonce;
                options.MaxAge = TimeSpan.FromMinutes(10);
                options.AcceptedAcrValues = [Acr];
                options.TrustedAudiences = [OtherAudience];
                options.AccessToken = AccessToken;
                options.RequireAccessTokenHash = true;
                options.AuthorizationCode = Code;
                options.RequireCodeHash = true;
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheTokenIsUntyped_IsValid()
    {
        var result = await IssueAndValidateAsync(
            "HS256",
            "",
            CreateClaims(),
            static _ => { },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateIdToken_WhenEveryAudienceIsTrustedAndThereIsNoAzp_IsValid()
    {
        var claims = CreateClaims();
        claims["aud"] = new[] { ClientId, OtherAudience };

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.TrustedAudiences = [OtherAudience],
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheHashesAreAbsentAndNotRequired_IsValid()
    {
        var result = await IssueAndValidateAsync(
            CreateClaims(),
            static options =>
            {
                options.AccessToken = AccessToken;
                options.AuthorizationCode = Code;
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheTypeIsAnotherKind_FailsWithInvalidTokenType()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            "HS256",
            JoseTokenTypes.LogoutJwt,
            claims,
            static _ => { },
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheIssuerIsAnother_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims["iss"] = "https://other.example";

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAudienceLacksTheClient_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims["aud"] = OtherAudience;

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.TrustedAudiences = [OtherAudience],
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenAnAudienceIsNotTrusted_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims["aud"] = new[] { ClientId, OtherAudience };
        claims["azp"] = ClientId;

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAzpIsAnother_FailsWithInvalidAuthorizedParty()
    {
        var claims = CreateClaims();
        claims["azp"] = "other-client";

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthorizedParty, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheTokenHasExpired_FailsWithExpired()
    {
        var claims = CreateClaims();
        claims["exp"] = UtcNow.AddMinutes(-10).ToUnixTimeSeconds();
        claims["iat"] = UtcNow.AddMinutes(-20).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.Expired, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheExpirationIsMissing_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove("exp");

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheIssuedAtIsMissing_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove("iat");

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheSubjectIsMissing_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims.Remove("sub");

        var result = await IssueAndValidateAsync(claims, static _ => { }, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheNonceIsAnother_FailsWithInvalidNonce()
    {
        var claims = CreateClaims();
        claims["nonce"] = "another-nonce";

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.Nonce = Nonce,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidNonce, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheNonceIsMissing_FailsWithInvalidNonce()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.Nonce = Nonce,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidNonce, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAuthTimeIsTooOld_FailsWithInvalidAuthTime()
    {
        var claims = CreateClaims();
        claims["auth_time"] = UtcNow.AddMinutes(-20).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.MaxAge = TimeSpan.FromMinutes(10),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAuthTimeIsMissing_FailsWithInvalidAuthTime()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.MaxAge = TimeSpan.FromMinutes(10),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAcrIsNotAccepted_FailsWithInvalidAcr()
    {
        var claims = CreateClaims();
        claims["acr"] = "urn:mace:incommon:iap:bronze";

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.AcceptedAcrValues = [Acr],
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAcr, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAtHashIsOfAnotherAccessToken_FailsWithInvalidAccessTokenHash()
    {
        var claims = CreateClaims();
        claims["at_hash"] = ComputeHash("another-access-token");

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.AccessToken = AccessToken,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAccessTokenHash, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAtHashIsMissingAndRequired_FailsWithInvalidAccessTokenHash()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            claims,
            static options =>
            {
                options.AccessToken = AccessToken;
                options.RequireAccessTokenHash = true;
            },
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAccessTokenHash, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheCHashIsOfAnotherCode_FailsWithInvalidCodeHash()
    {
        var claims = CreateClaims();
        claims["c_hash"] = ComputeHash("another-code");

        var result = await IssueAndValidateAsync(
            claims,
            static options => options.AuthorizationCode = Code,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCodeHash, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheCHashIsMissingAndRequired_FailsWithInvalidCodeHash()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            claims,
            static options =>
            {
                options.AuthorizationCode = Code;
                options.RequireCodeHash = true;
            },
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCodeHash, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIdToken_WhenTheAlgorithmIsNotListed_FailsWithAlgorithmNotPermitted()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            "HS384",
            JoseTokenTypes.Jwt,
            claims,
            static _ => { },
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    #endregion
}
