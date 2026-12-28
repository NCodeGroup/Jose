// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Text.Json;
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

// See ADR-1643 decision 6.
public sealed class AccessTokenBuilderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "https://api.example";
    private const string Subject = "alice";
    private const string ClientId = "s6BhdRkqt3";
    private const string TokenId = "dbe39bf3a3ba4238";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the tokens at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates a builder of an access token with the required claims alone, issued at <see cref="UtcNow"/> and
    /// expiring five minutes later.
    /// </summary>
    /// <param name="credentials">The credentials that sign the token.</param>
    /// <returns>The new builder.</returns>
    private static AccessTokenBuilder CreateBuilder(JoseSigningCredentials credentials) =>
        new(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        );

    /// <summary>
    /// Signs the token a builder builds with a new key from <paramref name="provider"/>, and validates it with the
    /// access token profile.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory, the JWT issuer and the validator.</param>
    /// <param name="createBuilder">Creates the builder from the credentials that sign the token.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        ServiceProvider provider,
        Func<JoseSigningCredentials, AccessTokenBuilder> createBuilder,
        CancellationToken cancellationToken
    )
    {
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(createBuilder(credentials).Build(), cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateAccessToken(Issuer, Audience);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region Constructor Tests

    [Fact]
    public async Task Constructor_WhenTheSubjectIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                "",
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("subject", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("audiences", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheTokenExpiresWhenItIsIssued_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow
            )
        );

        Assert.Equal("expires", exception.ParamName);
        Assert.StartsWith("The token must expire after it is issued.", exception.Message);
    }

    [Fact]
    public void Constructor_WhenTheSigningCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AccessTokenBuilder(
                null!,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                "",
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheClientIdIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                "",
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("clientId", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheTokenIdIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                "",
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("tokenId", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        IReadOnlyList<string> audiences = [Audience, ""];

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                audiences,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("audiences", exception.ParamName);
    }

    #endregion

    #region TokenType Property Tests

    [Fact]
    public async Task TokenType_WhenEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                TokenType = "",
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion

    #region SubjectClaims Property Tests

    [Fact]
    public async Task SubjectClaims_WhenAClaimIsNull_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                SubjectClaims = [null!],
            }
        );

        Assert.Equal("SubjectClaims", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheAccessTokenType()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials).Build();

        Assert.Equal(JoseTokenTypes.AccessTokenJwt, parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheRequiredClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials).Build();

        Assert.Equal(Issuer, parameters.Issuer);
        Assert.Equal(Audience, Assert.Single(parameters.Audiences));
        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow.AddMinutes(5), parameters.Expires);
        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(Subject, parameters.ExtraPayloadClaims["sub"]);
        Assert.Equal(ClientId, parameters.ExtraPayloadClaims["client_id"]);
        Assert.Equal(TokenId, parameters.ExtraPayloadClaims["jti"]);
    }

    [Fact]
    public async Task Build_WhenScopesAreSet_JoinsThemWithSpaces()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = ["openid", "orders.read"],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("openid orders.read", parameters.ExtraPayloadClaims["scope"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("orders.read orders.write")]
    public async Task Build_WhenAScopeIsEmptyOrHoldsASpace_ThrowsInvalidOperationException(
        string scope
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = [scope],
        };

        Assert.Throws<InvalidOperationException>(() => builder.Build());
    }

    [Fact]
    public async Task Build_WhenTheScopesAreEmpty_WritesNoScopeClaim()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = [],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.DoesNotContain("scope", parameters.ExtraPayloadClaims);
    }

    [Fact]
    public async Task Build_WhenTheRolesAreEmpty_WritesNoRolesClaim()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Roles = [],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.DoesNotContain("roles", parameters.ExtraPayloadClaims);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Jti)]
    [InlineData(JoseClaimNames.Payload.ClientId)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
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
        var confirmation = new Dictionary<string, object>
        {
            ["jkt"] = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
        };
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object>
            {
                [JoseClaimNames.Payload.Cnf] = confirmation,
            },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Same(confirmation, parameters.ExtraPayloadClaims[JoseClaimNames.Payload.Cnf]);
    }

    public static TheoryData<string> OptionalClaimNames =>
        [
            JoseClaimNames.Payload.Scope,
            JoseClaimNames.Payload.AuthTime,
            JoseClaimNames.Payload.Acr,
            JoseClaimNames.Payload.Amr,
            JoseClaimNames.Payload.Roles,
            JoseClaimNames.Payload.Groups,
            JoseClaimNames.Payload.Entitlements,
        ];

    /// <summary>
    /// Creates a builder that sets the one optional property that writes <paramref name="claimName"/>, and the extra
    /// payload claims.
    /// </summary>
    /// <param name="credentials">The credentials that sign the token.</param>
    /// <param name="claimName">The name of the claim that the property writes.</param>
    /// <param name="extraPayloadClaims">The extra payload claims.</param>
    /// <returns>The new builder.</returns>
    private static AccessTokenBuilder CreateBuilderWithOptionalClaim(
        JoseSigningCredentials credentials,
        string claimName,
        IReadOnlyDictionary<string, object> extraPayloadClaims
    ) =>
        claimName switch
        {
            JoseClaimNames.Payload.Scope => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                Scopes = ["orders.read"],
            },
            JoseClaimNames.Payload.AuthTime => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                AuthenticationTime = UtcNow.AddMinutes(-1),
            },
            JoseClaimNames.Payload.Acr => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                AuthenticationContextClass = "urn:mace:incommon:iap:silver",
            },
            JoseClaimNames.Payload.Amr => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                AuthenticationMethods = ["pwd"],
            },
            JoseClaimNames.Payload.Roles => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                Roles = ["reader"],
            },
            JoseClaimNames.Payload.Groups => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                Groups = ["admins"],
            },
            JoseClaimNames.Payload.Entitlements => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                ExtraPayloadClaims = extraPayloadClaims,
                Entitlements = ["orders"],
            },
            _ => throw new ArgumentOutOfRangeException(nameof(claimName)),
        };

    [Theory]
    [MemberData(nameof(OptionalClaimNames))]
    public async Task Build_WhenAnExtraClaimIsOneASetPropertyWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = CreateBuilderWithOptionalClaim(
            credentials,
            claimName,
            new Dictionary<string, object> { [claimName] = "other-value" }
        );

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Theory]
    [MemberData(nameof(OptionalClaimNames))]
    public async Task Build_WhenAnExtraClaimIsOneAnUnsetPropertyWrites_WritesIt(string claimName)
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("other-value", parameters.ExtraPayloadClaims[claimName]);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.ClientId)]
    [InlineData(JoseClaimNames.Payload.Scope)]
    public async Task Build_WhenASubjectClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimType
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = ["orders.read"],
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
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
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
    public async Task Build_WhenNotBeforeIsSetAndAnExtraClaimIsNbf_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { ["nbf"] = 0L },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The extra payload claims hold the 'nbf' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsNullAndAnExtraClaimIsNbf_WritesIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            NotBefore = null,
            ExtraPayloadClaims = new Dictionary<string, object> { ["nbf"] = 0L },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(0L, parameters.ExtraPayloadClaims["nbf"]);
        Assert.Null(parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsSetAndASubjectClaimIsNbf_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            SubjectClaims = [new Claim("nbf", "0")],
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The subject claims hold the 'nbf' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsNullAndASubjectClaimIsNbf_ReturnsIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            NotBefore = null,
            SubjectClaims = [new Claim("nbf", "0")],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.SubjectClaims);
        Assert.Contains(parameters.SubjectClaims, x => x.Type == "nbf");
    }

    [Fact]
    public async Task Build_WhenAStatusIsSetAndAnExtraClaimIsStatus_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            StatusListReference = new StatusListReference(7, "https://status.example/lists/1"),
            ExtraPayloadClaims = new Dictionary<string, object> { ["status"] = "active" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The claims hold the 'status' claim, which StatusListReference writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenCalled_SetsNotBeforeToTheIssueTime()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials).Build();

        Assert.Equal(UtcNow, parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsNoTokenLifetimeCheck()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials).Build();

        Assert.False(parameters.EnsureTokenLifetime);
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsNull_SetsNoNotBefore()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            NotBefore = null,
        };

        var parameters = builder.Build();

        Assert.Null(parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsNotBeforeTheExpiry_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            NotBefore = UtcNow.AddMinutes(5),
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token must expire after it becomes valid.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsJustBeforeTheExpiry_ReturnsIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var notBefore = UtcNow.AddMinutes(5).AddTicks(-1);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            NotBefore = notBefore,
        };

        var parameters = builder.Build();

        Assert.Equal(notBefore, parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenNotBeforeIsAfterTheExpiry_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new AccessTokenBuilder(
            credentials,
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            NotBefore = UtcNow.AddMinutes(6),
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token must expire after it becomes valid.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheTokenIsEncoded_ValidatesUnderTheAccessTokenProfile()
    {
        await using var provider = ValidationContexts.CreateProvider();

        var result = await IssueAndValidateAsync(
            provider,
            credentials => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                Scopes = ["openid", "orders.read"],
                AuthenticationTime = UtcNow.AddMinutes(-1),
                AuthenticationContextClass = "urn:mace:incommon:iap:silver",
                AuthenticationMethods = ["pwd", "otp"],
                Groups = ["admins"],
                Entitlements = ["orders"],
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenRolesAreSet_WritesThemAsAJsonArray()
    {
        await using var provider = ValidationContexts.CreateProvider();

        var result = await IssueAndValidateAsync(
            provider,
            credentials => new AccessTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                Roles = ["reader", "writer"],
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.True(result.DecodedJwt.Payload.TryGetProperty("roles", out var roles));
        Assert.Equal(JsonValueKind.Array, roles.ValueKind);
        Assert.Equal(["reader", "writer"], roles.EnumerateArray().Select(x => x.GetString()));
    }

    // See ADR-1729: a caller shapes the header, the timing claims and the claims, and the token holds exactly those
    // beside the claims the builder always writes.
    [Fact]
    public async Task Build_WhenTheCallerShapesTheToken_IssuesExactlyThatToken()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var encryptionKey = ProfileTestKeys.CreateEncryptionKey(provider);
        var builder = new AccessTokenBuilder(
            ProfileTestKeys.CreateSigningCredentials(provider, key),
            Issuer,
            [Audience],
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            TokenType = "JWT",
            NotBefore = null,
            AddKeyIdHeader = false,
            EncryptionCredentials = ProfileTestKeys.CreateEncryptionCredentials(
                provider,
                encryptionKey
            ),
            ExtraSignatureHeaderClaims = new Dictionary<string, object> { ["tenant"] = "contoso" },
            ExtraEncryptionHeaderClaims = new Dictionary<string, object> { ["zone"] = "eu" },
            SubjectClaims =
            [
                new Claim(JoseClaimNames.Payload.Scope, "orders.read"),
                new Claim("name", "Alice"),
                new Claim("role", "reader"),
                new Claim("role", "writer"),
            ],
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .UseDecryptionKeys([encryptionKey]);

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.Equal(
            ["alg", "tenant", "typ"],
            result
                .DecodedJwt.Header.EnumerateObject()
                .Select(x => x.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal("JWT", result.DecodedJwt.Header.GetProperty("typ").GetString());
        Assert.Equal("contoso", result.DecodedJwt.Header.GetProperty("tenant").GetString());
        Assert.NotNull(result.DecodedJwt.EncryptionHeader);
        Assert.Equal(
            "eu",
            result.DecodedJwt.EncryptionHeader.Value.GetProperty("zone").GetString()
        );
        Assert.Equal(
            ["aud", "client_id", "exp", "iat", "iss", "jti", "name", "role", "scope", "sub"],
            result
                .DecodedJwt.Payload.EnumerateObject()
                .Select(x => x.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal("orders.read", result.DecodedJwt.Payload.GetProperty("scope").GetString());
        Assert.Equal("Alice", result.DecodedJwt.Payload.GetProperty("name").GetString());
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
