// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641 decision 1, ADR-1643 decision 6 and ADR-1645.
public sealed class LogoutTokenBuilderTests
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the tokens at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new LogoutTokenBuilder(null!, Issuer, ClientId, UtcNow)
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new LogoutTokenBuilder(credentials, "", ClientId, UtcNow)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheClientIdIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new LogoutTokenBuilder(credentials, Issuer, "", UtcNow)
        );

        Assert.Equal("clientId", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheLogoutType()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        Assert.Equal("logout+jwt", parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheIssuer()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        Assert.Equal(Issuer, parameters.Issuer);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheClientAsTheSoleAudience()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        Assert.Equal(ClientId, Assert.Single(parameters.Audiences));
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheIssueTime()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        Assert.Equal(UtcNow, parameters.IssuedAt);
    }

    [Fact]
    public async Task Build_WhenCalled_WritesNoNotBefore()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        Assert.False(parameters.EnsureTokenLifetime);
        Assert.Null(parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenCalled_WritesOneEmptyLogoutEvent()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        var events = Assert.IsType<Dictionary<string, object>>(
            parameters.ExtraPayloadClaims["events"]
        );
        var logoutEvent = Assert.IsType<Dictionary<string, object>>(Assert.Single(events).Value);
        Assert.Equal(
            "http://schemas.openid.net/event/backchannel-logout",
            Assert.Single(events).Key
        );
        Assert.Empty(logoutEvent);
    }

    [Fact]
    public async Task Build_WhenNoLifetimeIsSet_ExpiresTwoMinutesAfterIssue()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
        };

        var parameters = builder.Build();

        Assert.Equal(UtcNow.AddMinutes(2), parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenNeitherSubjectNorSessionIsSet_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow);

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("A logout token needs a subject, a session or both.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheSubjectIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The subject is empty.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheSessionIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            SessionId = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The session identifier is empty.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenOnlyTheSubjectIsSet_WritesNoSessionIdentifier()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("248289761001", parameters.ExtraPayloadClaims["sub"]);
        Assert.DoesNotContain("sid", parameters.ExtraPayloadClaims.Keys);
    }

    [Fact]
    public async Task Build_WhenOnlyTheSessionIsSet_WritesNoSubject()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("08a5019c-17e1-4977-8f42-65a12843ea02", parameters.ExtraPayloadClaims["sid"]);
        Assert.DoesNotContain("sub", parameters.ExtraPayloadClaims.Keys);
    }

    [Fact]
    public async Task Build_WhenTheLifetimeIsSet_ExpiresAfterIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            Lifetime = TimeSpan.FromSeconds(30),
        };

        var parameters = builder.Build();

        Assert.Equal(UtcNow.AddSeconds(30), parameters.Expires);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-30)]
    public async Task Build_WhenTheLifetimeIsNotPositive_ThrowsInvalidOperationException(
        int seconds
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            Lifetime = TimeSpan.FromSeconds(seconds),
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The lifetime is not positive.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheTokenWouldExpirePastTheLargestTime_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, issuedAt)
        {
            Subject = "248289761001",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token would expire past the largest time.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenNoTokenIdIsSet_WritesSixteenRandomBytes()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        var tokenId = Assert.IsType<string>(parameters.ExtraPayloadClaims["jti"]);
        var bytes = BinaryTextEncoding.DecodeToArray(tokenId, BinaryTextFormat.Base64UrlStrict);
        Assert.Equal(16, bytes.Length);
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            TokenId = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token identifier is empty.", exception.Message);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Jti)]
    [InlineData(JoseClaimNames.Payload.Events)]
    [InlineData(JoseClaimNames.Payload.Sid)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAnExtraClaimIsTheNonce_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            ExtraPayloadClaims = new Dictionary<string, object>
            {
                [JoseClaimNames.Payload.Nonce] = "other-value",
            },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The extra payload claims hold the 'nonce' claim, which a logout token must not hold.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAnExtraClaimIsAnother_WritesIt()
    {
        const string claimName = "https://server.example.com/tenant";
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "tenant-1" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("tenant-1", parameters.ExtraPayloadClaims[claimName]);
    }

    [Fact]
    public async Task Build_WhenNoEncryptionCredentialsAreSet_WritesNoEncryptionHeaderClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
        };

        var parameters = builder.Build();

        Assert.Null(parameters.EncryptionCredentials);
        Assert.Null(parameters.ExtraEncryptionHeaderClaims);
    }

    [Fact]
    public async Task Build_WhenTheEncryptionCredentialsAreSet_ReplicatesTheIssuerInTheEncryptionHeader()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var encryptionCredentials = ProfileTestKeys.CreateEncryptionCredentials(provider);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            EncryptionCredentials = encryptionCredentials,
        };

        var parameters = builder.Build();

        Assert.Same(encryptionCredentials, parameters.EncryptionCredentials);
        Assert.NotNull(parameters.ExtraEncryptionHeaderClaims);
        var claim = Assert.Single(parameters.ExtraEncryptionHeaderClaims);
        Assert.Equal(JoseClaimNames.Payload.Iss, claim.Key);
        Assert.Equal(Issuer, claim.Value);
    }

    [Fact]
    public async Task Build_WhenSignedThenEncryptedAndValidated_CarriesTheIssuerInTheEncryptionHeader()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var encryptionKey = ProfileTestKeys.CreateEncryptionKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
            EncryptionCredentials = ProfileTestKeys.CreateEncryptionCredentials(
                provider,
                encryptionKey
            ),
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
            ValidKeyManagementAlgorithms = [AlgorithmNames.KeyManagement.Direct],
            ValidContentEncryptionAlgorithms = [AlgorithmNames.AuthenticatedEncryption.Aes256Gcm],
        }
            .UseValidationKeys([key])
            .UseDecryptionKeys([encryptionKey])
            .ValidateLogoutToken(Issuer, ClientId);

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.NotNull(result.DecodedJwt);
        var encryptionHeader = Assert.NotNull(result.DecodedJwt.EncryptionHeader);
        Assert.Equal(Issuer, encryptionHeader.GetProperty(JoseClaimNames.Payload.Iss).GetString());
    }

    [Fact]
    public async Task Build_WhenSignedAndValidated_IsValidAndReadsBackTheClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var builder = new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
        {
            Subject = "248289761001",
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateLogoutToken(Issuer, ClientId);

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.NotNull(result.DecodedJwt);
        Assert.Equal("08a5019c-17e1-4977-8f42-65a12843ea02", result.DecodedJwt.GetSessionId());
        Assert.True(
            result.DecodedJwt.TryGetSecurityEvent(SecurityEventTypes.BackChannelLogout, out _)
        );
    }

    #endregion
}
