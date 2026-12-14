// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

// See ADR-1641, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class SecurityEventTokenProfileExtensionsTests
{
    private const string Issuer = "https://idp.example.com/";
    private const string Audience = "https://receiver.example.com/";
    private const string EventType =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use.
    /// </summary>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    private static JwtValidationParameters CreateParameters() =>
        new() { ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.EcdsaSha256] };

    #region ValidateSecurityEventToken Tests

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_RequiresTheSecurityEventType()
    {
        var parameters = CreateParameters();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.SecurityEventJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_RequiresAnIssuedAtButNoExpiration()
    {
        var parameters = CreateParameters();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.False(requirement.RequireExpirationTime);
        Assert.True(requirement.RequireIssuedAt);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_AddsTheEventsAndTheNonceRequirements()
    {
        var parameters = CreateParameters();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        var prohibited = Assert.Single(
            parameters.Requirements.OfType<ProhibitedClaimRequirement>()
        );
        Assert.Empty(events.RequiredEventTypes);
        Assert.Equal(JoseClaimNames.Payload.Nonce, prohibited.ClaimName);
        Assert.Equal(7, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenRequiredEventTypesAreSet_CapturesThem()
    {
        var parameters = CreateParameters();

        parameters.ValidateSecurityEventToken(Issuer, Audience, static options =>
            options.RequiredEventTypes = [EventType]
        );

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        Assert.Equal<string>([EventType], events.RequiredEventTypes);
    }

    [Theory]
    [InlineData("", Audience, "issuer")]
    [InlineData(Issuer, "", "audience")]
    public void ValidateSecurityEventToken_WhenTheIssuerOrAudienceIsEmpty_ThrowsArgumentException(
        string issuer,
        string audience,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateSecurityEventToken(issuer, audience)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenTheOptionsActionIsNull_ThrowsArgumentNullException()
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenARequiredEventTypeIsEmpty_ThrowsArgumentException()
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience, static options =>
                options.RequiredEventTypes = [""]
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    #endregion
}
