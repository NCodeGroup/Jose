// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.StatusLists;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1718.
public sealed class UserInfoResponseBuilderTests
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";
    private const string Subject = "248289761001";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the responses at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new UserInfoResponseBuilder(
                null!,
                Issuer,
                ClientId,
                Subject,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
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
            new UserInfoResponseBuilder(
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
    public async Task Constructor_WhenItExpiresBeforeIssue_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new UserInfoResponseBuilder(
                credentials,
                Issuer,
                ClientId,
                Subject,
                UtcNow,
                UtcNow.AddMinutes(-1)
            )
        );

        Assert.Equal("expires", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenItExpiresAtIssue_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new UserInfoResponseBuilder(credentials, Issuer, ClientId, Subject, UtcNow, UtcNow)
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
        var builder = new UserInfoResponseBuilder(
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
        var builder = new UserInfoResponseBuilder(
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
    public async Task Build_WhenCalled_WritesTheIdentifyingClaimsAndTheEndUsersClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new UserInfoResponseBuilder(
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
                ["name"] = "Jane Doe",
                ["email"] = "janedoe@example.com",
            },
        };

        var parameters = builder.Build();

        Assert.Equal(JoseTokenTypes.Jwt, parameters.TokenType);
        Assert.Equal(Issuer, parameters.Issuer);
        Assert.Equal([ClientId], parameters.Audiences);
        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow, parameters.NotBefore);
        Assert.Equal(UtcNow.AddMinutes(5), parameters.Expires);
        var claims = parameters.ExtraPayloadClaims;
        Assert.NotNull(claims);
        Assert.Equal(Subject, claims[JoseClaimNames.Payload.Sub]);
        Assert.Equal("Jane Doe", claims["name"]);
        Assert.Equal("janedoe@example.com", claims["email"]);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Nbf)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new UserInfoResponseBuilder(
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
    public async Task Build_WhenSignedAndValidated_ReadsBackTheClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var builder = new UserInfoResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { ["name"] = "Jane Doe" },
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateIssuer(Issuer)
            .ValidateAudience(ClientId)
            .ValidateTokenLifetime();

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.NotNull(result.DecodedJwt);
        var payload = result.DecodedJwt.Payload;
        Assert.Equal(Subject, payload.GetProperty("sub").GetString());
        Assert.Equal("Jane Doe", payload.GetProperty("name").GetString());
        Assert.Equal(ClientId, payload.GetProperty("aud").GetString());
    }

    #endregion
}
