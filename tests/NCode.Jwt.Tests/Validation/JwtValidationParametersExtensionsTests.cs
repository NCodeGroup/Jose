// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// Provides tests for <see cref="JwtValidationParametersExtensions"/>.
/// </summary>
public sealed class JwtValidationParametersExtensionsTests
{
    #region UseValidationKeys Tests

    [Fact]
    public void UseValidationKeys_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseValidationKeys([])
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void UseValidationKeys_WhenTheKeysAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IReadOnlyCollection<SecretKey> secretKeys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseValidationKeys(secretKeys)
        );

        Assert.Equal("secretKeys", exception.ParamName);
    }

    [Fact]
    public void UseValidationKeys_WhenAKeyIsNull_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseValidationKeys([null!])
        );

        Assert.Equal("secretKeys", exception.ParamName);
        Assert.StartsWith("A secret key is null.", exception.Message);
        Assert.Null(parameters.ValidationKeys);
    }

    [Fact]
    public void UseValidationKeys_WhenTheCallerChangesItsCollectionAfterward_KeepsTheKeysItWasGiven()
    {
        var parameters = new JwtValidationParameters();
        List<SecretKey> secretKeys = [];

        parameters.UseValidationKeys(secretKeys);
        secretKeys.Add(null!);

        Assert.NotNull(parameters.ValidationKeys);
        Assert.Empty(parameters.ValidationKeys);
    }

    #endregion

    #region UseDecryptionKeys Tests

    [Fact]
    public void UseDecryptionKeys_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseDecryptionKeys([])
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void UseDecryptionKeys_WhenTheKeysAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IReadOnlyCollection<SecretKey> secretKeys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseDecryptionKeys(secretKeys)
        );

        Assert.Equal("secretKeys", exception.ParamName);
    }

    [Fact]
    public void UseDecryptionKeys_WhenAKeyIsNull_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseDecryptionKeys([null!])
        );

        Assert.Equal("secretKeys", exception.ParamName);
        Assert.StartsWith("A secret key is null.", exception.Message);
        Assert.Null(parameters.DecryptionKeys);
    }

    [Fact]
    public void UseDecryptionKeys_WhenTheCallerChangesItsCollectionAfterward_KeepsTheKeysItWasGiven()
    {
        var parameters = new JwtValidationParameters();
        List<SecretKey> secretKeys = [];

        parameters.UseDecryptionKeys(secretKeys);
        secretKeys.Add(null!);

        Assert.NotNull(parameters.DecryptionKeys);
        Assert.Empty(parameters.DecryptionKeys);
    }

    #endregion

    #region AddRequirement Tests

    [Fact]
    public void AddRequirement_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.AddRequirement(new TokenReplayRequirement())
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void AddRequirement_WhenTheRequirementIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.AddRequirement(null!)
        );

        Assert.Equal("requirement", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region RequireAssertion Tests

    [Fact]
    public void RequireAssertion_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.RequireAssertion(static (_, _) => ValueTask.FromResult(true))
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void RequireAssertion_WhenTheAssertionIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.RequireAssertion(null!)
        );

        Assert.Equal("assertion", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region ValidateClaim Tests

    [Fact]
    public void ValidateClaim_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateClaim("sub", usePayload: true, allowCollection: false, ["24400320"])
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateClaim_WhenTheValidValuesAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IReadOnlyCollection<string> validValues = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateClaim("sub", usePayload: true, allowCollection: false, validValues)
        );

        Assert.Equal("validValues", exception.ParamName);
    }

    [Fact]
    public void ValidateClaim_WhenTheValidValuesAreEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateClaim("sub", usePayload: true, allowCollection: false, [])
        );

        Assert.Equal("validValues", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region ValidateIssuer Tests

    [Fact]
    public void ValidateIssuer_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIssuer("https://issuer.example")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateIssuer_WhenTheIssuersAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IEnumerable<string> validIssuers = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIssuer(validIssuers)
        );

        Assert.Equal("validIssuers", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void ValidateIssuer_WhenAnIssuerIsNullOrEmpty_ThrowsArgumentException(string? issuer)
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIssuer("https://issuer.example", issuer!)
        );

        Assert.Equal("validIssuers", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    [Fact]
    public void ValidateIssuer_WhenNoIssuerIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() => parameters.ValidateIssuer());

        Assert.Equal("validIssuers", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region ValidateAudience Tests

    [Fact]
    public void ValidateAudience_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAudience("https://api.example")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateAudience_WhenTheAudiencesAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IEnumerable<string> validAudiences = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAudience(validAudiences)
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void ValidateAudience_WhenAnAudienceIsNullOrEmpty_ThrowsArgumentException(
        string? audience
    )
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAudience("https://api.example", audience!)
        );

        Assert.Equal("validAudiences", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    [Fact]
    public void ValidateAudience_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() => parameters.ValidateAudience());

        Assert.Equal("validAudiences", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region ValidateTokenType Tests

    [Fact]
    public void ValidateTokenType_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenType("at+jwt")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateTokenType_WhenTheTokenTypesAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IEnumerable<string> validTokenTypes = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenType(validTokenTypes)
        );

        Assert.Equal("validTokenTypes", exception.ParamName);
    }

    [Fact]
    public void ValidateTokenType_WhenNoTokenTypeIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() => parameters.ValidateTokenType());

        Assert.Equal("validTokenTypes", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region ValidateTokenLifetime Tests

    [Fact]
    public void ValidateTokenLifetime_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenLifetime()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateTokenLifetime_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenLifetime(null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public void ValidateTokenLifetime_WhenTheMaxLifetimeIsNotPositive_ThrowsArgumentException(
        long ticks
    )
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateTokenLifetime(options =>
                options.MaxLifetime = TimeSpan.FromTicks(ticks)
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
        Assert.StartsWith("The maximum lifetime must be positive.", exception.Message);
        Assert.Empty(parameters.Requirements);
    }

    [Fact]
    public void ValidateTokenLifetime_WhenTheMaxLifetimeIsPositive_AddsItsRequirement()
    {
        var parameters = new JwtValidationParameters();

        parameters.ValidateTokenLifetime(options => options.MaxLifetime = TimeSpan.FromTicks(1));

        var requirement = Assert.IsType<TokenLifetimeRequirement>(
            Assert.Single(parameters.Requirements)
        );
        Assert.Equal(TimeSpan.FromTicks(1), requirement.MaxLifetime);
    }

    #endregion

    #region ValidateCertificateLifetime Tests

    [Fact]
    public void ValidateCertificateLifetime_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateCertificateLifetime()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion

    #region ValidateTokenReplay Tests

    [Fact]
    public void ValidateTokenReplay_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenReplay()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion

    #region ValidateReplicatedClaims Tests

    [Fact]
    public void ValidateReplicatedClaims_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateReplicatedClaims()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    // RFC 7519 §10.4.1 registers iss, sub and aud as JWE header parameters. See ADR-1710.
    [Fact]
    public void ValidateReplicatedClaims_WhenCalled_AddsARequirementForIssSubAndAud()
    {
        var parameters = new JwtValidationParameters();

        var result = parameters.ValidateReplicatedClaims();

        Assert.Same(parameters, result);
        Assert.Equal<IJwtValidationRequirement>(
            [
                new ReplicatedClaimRequirement(JoseClaimNames.Payload.Iss),
                new ReplicatedClaimRequirement(JoseClaimNames.Payload.Sub),
                new ReplicatedClaimRequirement(JoseClaimNames.Payload.Aud),
            ],
            parameters.Requirements
        );
    }

    #endregion

    #region ValidateTokenStatus Tests

    [Fact]
    public void ValidateTokenStatus_WhenTheParametersAreNull_ThrowsArgumentNullExceptionNamingThemFirst()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenStatus(null!, null!)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion
}
