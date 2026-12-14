// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

// See ADR-1641, ADR-1643, ADR-1644 and ADR-1645.
public sealed class AuthorizationResponseProfileExtensionsTests
{
    private const string Issuer = "https://accounts.example.com";
    private const string ClientId = "s6BhdRkqt3";

    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use.
    /// </summary>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    private static JwtValidationParameters CreateParameters() =>
        new() { ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.EcdsaSha256] };

    /// <summary>
    /// Finds the single <see cref="ClaimValueRequirement"/> of a claim.
    /// </summary>
    /// <param name="parameters">The parameters that hold the requirements.</param>
    /// <param name="claimName">The name of the claim the requirement checks.</param>
    /// <returns>The requirement.</returns>
    private static ClaimValueRequirement GetClaimValueRequirement(
        JwtValidationParameters parameters,
        string claimName
    ) =>
        Assert.Single(parameters.Requirements.OfType<ClaimValueRequirement>(), requirement =>
            requirement.ClaimName == claimName
        );

    #region ValidateAuthorizationResponse Tests

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_AcceptsAnUntypedTokenOrTheJwtType()
    {
        var parameters = CreateParameters();

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.Jwt], requirement.ValidTokenTypes);
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_RequiresTheServerAsIssuer()
    {
        var parameters = CreateParameters();

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var issuer = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Iss);
        Assert.Equal([Issuer], issuer.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, issuer.FailureCode);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_RequiresTheClientAsTheSoleAudience()
    {
        var parameters = CreateParameters();

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var audience = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Aud);
        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ClientId], audience.ValidValues);
        Assert.Equal([ClientId], trusted.TrustedAudiences);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_RequiresAnExpirationWithNoMaximumLifetime()
    {
        var parameters = CreateParameters();
        parameters.ClockSkew = TimeSpan.FromMinutes(1);

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.True(requirement.RequireExpirationTime);
        Assert.Null(requirement.MaxLifetime);
        Assert.Equal(TimeSpan.FromMinutes(1), requirement.ClockSkew);
        Assert.Equal(5, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_ChangesNoKeyOrAlgorithm()
    {
        var parameters = CreateParameters();
        var algorithms = parameters.ValidSignatureAlgorithms;

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        Assert.Same(algorithms, parameters.ValidSignatureAlgorithms);
        Assert.Null(parameters.ValidationKeys);
        Assert.Null(parameters.DecryptionKeys);
        Assert.Null(parameters.ResolveValidationKeysAsync);
    }

    [Theory]
    [InlineData("", ClientId, "issuer")]
    [InlineData(Issuer, "", "clientId")]
    public void ValidateAuthorizationResponse_WhenTheIssuerOrClientIdIsEmpty_ThrowsArgumentException(
        string issuer,
        string clientId,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAuthorizationResponse(issuer, clientId)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public void ValidateAuthorizationResponse_WhenTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAuthorizationResponse(issuer!, clientId!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAuthorizationResponse(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAuthorizationResponse(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion
}
