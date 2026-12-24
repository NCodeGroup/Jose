// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1718.
public sealed class IdTokenBuilderTests
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";
    private const string Subject = "248289761001";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the tokens at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates a builder of an ID token with the required claims alone, issued at <see cref="UtcNow"/> and expiring
    /// five minutes later.
    /// </summary>
    /// <param name="credentials">The credentials that sign the token.</param>
    /// <returns>The new builder.</returns>
    private static IdTokenBuilder CreateBuilder(JoseSigningCredentials credentials) =>
        new(credentials, Issuer, ClientId, Subject, UtcNow, UtcNow.AddMinutes(5));

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new IdTokenBuilder(null!, Issuer, ClientId, Subject, UtcNow, UtcNow.AddMinutes(5))
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("clientId")]
    [InlineData("subject")]
    public async Task Constructor_WhenAValueIsEmpty_ThrowsArgumentException(string paramName)
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new IdTokenBuilder(
                credentials,
                paramName == "issuer" ? "" : Issuer,
                paramName == "clientId" ? "" : ClientId,
                paramName == "subject" ? "" : Subject,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenItExpiresAtIssue_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new IdTokenBuilder(credentials, Issuer, ClientId, Subject, UtcNow, UtcNow)
        );

        Assert.Equal("expires", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenEncryptionCredentialsAreSet_PassesThemToTheParameters()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var encryption = ProfileTestKeys.CreateEncryptionCredentials(provider);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            EncryptionCredentials = encryption,
        };

        var parameters = builder.Build();

        Assert.Same(encryption, parameters.EncryptionCredentials);
    }

    [Fact]
    public async Task Build_WhenAStatusListReferenceIsSet_PassesItToTheParameters()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var reference = new StatusListReference(7, "https://status.example/lists/1");
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            StatusListReference = reference,
        };

        var parameters = builder.Build();

        Assert.Equal(reference, parameters.StatusListReference);
    }

    [Fact]
    public async Task Build_WhenCalled_WritesTheRequiredClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials).Build();

        Assert.Equal(JoseTokenTypes.Jwt, parameters.TokenType);
        Assert.Same(credentials, parameters.SigningCredentials);
        Assert.Equal(Issuer, parameters.Issuer);
        Assert.Equal([ClientId], parameters.Audiences);
        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow, parameters.NotBefore);
        Assert.Equal(UtcNow.AddMinutes(5), parameters.Expires);
        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(Subject, parameters.ExtraPayloadClaims[JoseClaimNames.Payload.Sub]);
        Assert.Single(parameters.ExtraPayloadClaims);
    }

    [Fact]
    public async Task Build_WhenTheOptionalClaimsAreSet_WritesThem()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Nonce = "n-0S6_WzA2Mj",
            AuthenticationTime = UtcNow.AddMinutes(-1),
            AuthenticationContextClass = "urn:mace:incommon:iap:silver",
            AuthenticationMethods = ["pwd", "otp"],
            AuthorizedParty = ClientId,
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        var claims = parameters.ExtraPayloadClaims;
        Assert.NotNull(claims);
        Assert.Equal("n-0S6_WzA2Mj", claims[JoseClaimNames.Payload.Nonce]);
        Assert.Equal(
            UtcNow.AddMinutes(-1).ToUnixTimeSeconds(),
            claims[JoseClaimNames.Payload.AuthTime]
        );
        Assert.Equal("urn:mace:incommon:iap:silver", claims[JoseClaimNames.Payload.Acr]);
        Assert.Equal(new[] { "pwd", "otp" }, claims[JoseClaimNames.Payload.Amr]);
        Assert.Equal(ClientId, claims[JoseClaimNames.Payload.Azp]);
        Assert.Equal("08a5019c-17e1-4977-8f42-65a12843ea02", claims[JoseClaimNames.Payload.Sid]);
    }

    [Fact]
    public async Task Build_WhenAnAuthenticationMethodIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            AuthenticationMethods = ["pwd", ""],
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("An authentication method is empty.", exception.Message);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Nbf)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Nonce)]
    [InlineData(JoseClaimNames.Payload.AuthTime)]
    [InlineData(JoseClaimNames.Payload.Acr)]
    [InlineData(JoseClaimNames.Payload.Amr)]
    [InlineData(JoseClaimNames.Payload.Azp)]
    [InlineData(JoseClaimNames.Payload.Sid)]
    [InlineData(JoseClaimNames.Payload.AtHash)]
    [InlineData(JoseClaimNames.Payload.CHash)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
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

    [Fact]
    public async Task Build_WhenAnExtraClaimIsAnother_WritesIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object>
            {
                ["email"] = "janedoe@example.com",
            },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("janedoe@example.com", parameters.ExtraPayloadClaims["email"]);
    }

    [Fact]
    public async Task Build_WhenTheAccessTokenIsNotAscii_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            AccessToken = "tök",
        };

        var exception = Assert.Throws<ArgumentException>(() => builder.Build());

        Assert.Equal("value", exception.ParamName);
    }

    [Fact]
    public async Task Build_WhenSignedAndValidated_PassesTheIdTokenProfileWithItsHashes()
    {
        const string accessToken = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
        const string code = "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk";
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Nonce = "n-0S6_WzA2Mj",
            AuthenticationTime = UtcNow.AddMinutes(-1),
            AccessToken = accessToken,
            AuthorizationCode = code,
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateIdToken(Issuer, ClientId, options =>
            {
                options.Nonce = "n-0S6_WzA2Mj";
                options.MaxAge = TimeSpan.FromMinutes(5);
                options.AccessToken = accessToken;
                options.RequireAccessTokenHash = true;
                options.AuthorizationCode = code;
                options.RequireCodeHash = true;
            });

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    #endregion
}
