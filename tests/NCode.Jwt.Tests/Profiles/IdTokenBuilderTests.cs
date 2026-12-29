// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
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

    #region SubjectClaims Property Tests

    [Fact]
    public async Task SubjectClaims_WhenAClaimIsNull_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new IdTokenBuilder(credentials, Issuer, ClientId, Subject, UtcNow, UtcNow.AddMinutes(5))
            {
                SubjectClaims = [null!],
            }
        );

        Assert.Equal("SubjectClaims", exception.ParamName);
    }

    [Fact]
    public async Task SubjectClaims_WhenTheCallersCollectionChanges_KeepsItsCopy()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var claims = new List<Claim> { new("name", "Jane Doe") };
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            SubjectClaims = claims,
        };

        claims.Add(new Claim("email", "janedoe@example.com"));

        Assert.NotNull(builder.SubjectClaims);
        Assert.Equal(["name"], builder.SubjectClaims.Select(x => x.Type));
    }

    #endregion

    #region ExtraEncryptionHeaderClaims Property Tests

    [Fact]
    public async Task ExtraEncryptionHeaderClaims_WhenTheCallersDictionaryChanges_KeepsItsCopyInOrder()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var parameters = new Dictionary<string, object> { ["zone"] = "eu", ["tier"] = "gold" };
        var builder = new IdTokenBuilder(
            credentials,
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraEncryptionHeaderClaims = parameters,
        };

        parameters["late"] = "value";

        Assert.NotNull(builder.ExtraEncryptionHeaderClaims);
        Assert.Equal(["zone", "tier"], builder.ExtraEncryptionHeaderClaims.Keys);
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

    // See ADR-1746 decision 3: the subject claims refuse the names that ExtraPayloadClaims refuses.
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
    public async Task Build_WhenASubjectClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimType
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
            SubjectClaims = [new Claim(claimType, "other-value")],
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The subject claims hold the '{claimType}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAStatusIsSetAndASubjectClaimIsStatus_ThrowsInvalidOperationException()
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
            StatusListReference = new StatusListReference(7, "https://status.example/lists/1"),
            SubjectClaims = [new Claim(JoseClaimNames.Payload.Status, "active")],
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The claims hold the 'status' claim, which StatusListReference writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenSubjectClaimsAndEncryptionHeaderClaimsAreSet_PassesThemToTheParameters()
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
            EncryptionCredentials = ProfileTestKeys.CreateEncryptionCredentials(provider),
            ExtraEncryptionHeaderClaims = new Dictionary<string, object> { ["zone"] = "eu" },
            SubjectClaims = [new Claim("name", "Jane Doe"), new Claim("role", "reader")],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraEncryptionHeaderClaims);
        Assert.Equal("eu", parameters.ExtraEncryptionHeaderClaims["zone"]);
        Assert.NotNull(parameters.SubjectClaims);
        Assert.Equal(["name", "role"], parameters.SubjectClaims.Select(x => x.Type));
        Assert.Equal(["Jane Doe", "reader"], parameters.SubjectClaims.Select(x => x.Value));
    }

    [Fact]
    public async Task Build_WhenSubjectClaimsAreUnset_PassesNoneToTheParameters()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials).Build();

        Assert.Null(parameters.SubjectClaims);
        Assert.Null(parameters.ExtraEncryptionHeaderClaims);
    }

    // See ADR-1746: an encrypted ID token carries the caller's encryption header parameters and subject claims,
    // and an extra payload claim replaces a subject claim of the same name.
    [Fact]
    public async Task Build_WhenEncryptedWithSubjectClaims_PassesTheIdTokenProfileWithThem()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var encryptionKey = ProfileTestKeys.CreateEncryptionKey(provider);
        var builder = new IdTokenBuilder(
            ProfileTestKeys.CreateSigningCredentials(provider, key),
            Issuer,
            ClientId,
            Subject,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            EncryptionCredentials = ProfileTestKeys.CreateEncryptionCredentials(
                provider,
                encryptionKey
            ),
            ExtraEncryptionHeaderClaims = new Dictionary<string, object> { ["zone"] = "eu" },
            SubjectClaims =
            [
                new Claim("name", "Jane Doe"),
                new Claim("email", "old@example.com"),
                new Claim("role", "reader"),
                new Claim("role", "writer"),
            ],
            ExtraPayloadClaims = new Dictionary<string, object>
            {
                ["email"] = "janedoe@example.com",
            },
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .UseDecryptionKeys([encryptionKey])
            .ValidateIdToken(Issuer, ClientId);

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.NotNull(result.DecodedJwt.EncryptionHeader);
        Assert.Equal(
            "eu",
            result.DecodedJwt.EncryptionHeader.Value.GetProperty("zone").GetString()
        );
        Assert.Equal(
            ["aud", "email", "exp", "iat", "iss", "name", "nbf", "role", "sub"],
            result
                .DecodedJwt.Payload.EnumerateObject()
                .Select(x => x.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal("Jane Doe", result.DecodedJwt.Payload.GetProperty("name").GetString());
        Assert.Equal(
            "janedoe@example.com",
            result.DecodedJwt.Payload.GetProperty("email").GetString()
        );
        Assert.Equal(
            ["reader", "writer"],
            result
                .DecodedJwt.Payload.GetProperty("role")
                .EnumerateArray()
                .Select(x => x.GetString())
        );
    }

    #endregion
}
