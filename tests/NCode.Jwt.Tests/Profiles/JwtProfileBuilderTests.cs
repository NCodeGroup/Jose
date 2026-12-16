// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.ObjectModel;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1685.
public sealed class JwtProfileBuilderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "https://api.example";
    private const string ClientId = "s6BhdRkqt3";
    private const string Subject = "alice";
    private const string TokenId = "dbe39bf3a3ba4238";

    /// <summary>
    /// Gets the current time of the validation tests.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Gets the reference to a token's status in a Token Status List.
    /// </summary>
    private static StatusListReference Reference { get; } =
        new(7, "https://status.example/lists/1");

    /// <summary>
    /// Gets the extra signature header parameters.
    /// </summary>
    private static Dictionary<string, object> HeaderClaims { get; } =
        new(StringComparer.Ordinal) { ["x5t#S256"] = "thumbprint" };

    /// <summary>
    /// Creates a profile's builder with every setting of <see cref="JwtProfileBuilder"/> set, and the claims as its
    /// extra claims or parameters, which the status list token's builder doesn't take.
    /// </summary>
    /// <param name="profile">The name of the profile.</param>
    /// <param name="credentials">The signing credentials.</param>
    /// <param name="claims">The extra claims or parameters.</param>
    /// <returns>The builder.</returns>
    private static JwtProfileBuilder CreateBuilder(
        string profile,
        JoseSigningCredentials credentials,
        Dictionary<string, object> claims
    ) =>
        profile switch
        {
            "AccessToken" => new AccessTokenBuilder(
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
                ExtraPayloadClaims = claims,
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "ClientAssertion" => new ClientAssertionBuilder(credentials, ClientId, Issuer, UtcNow)
            {
                ExtraPayloadClaims = claims,
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "IntrospectionResponse" => new IntrospectionResponseBuilder(
                credentials,
                Issuer,
                [Audience],
                UtcNow,
                new Dictionary<string, object>(StringComparer.Ordinal) { ["active"] = true }
            )
            {
                ExtraPayloadClaims = claims,
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "LogoutToken" => new LogoutTokenBuilder(credentials, Issuer, ClientId, UtcNow)
            {
                Subject = Subject,
                ExtraPayloadClaims = claims,
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "SecurityEventToken" => new SecurityEventTokenBuilder(
                credentials,
                Issuer,
                [Audience],
                UtcNow,
                new Dictionary<string, IReadOnlyDictionary<string, object>>(StringComparer.Ordinal)
                {
                    ["https://schemas.example/event"] = new Dictionary<string, object>(
                        StringComparer.Ordinal
                    ),
                }
            )
            {
                ExtraPayloadClaims = claims,
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "RequestObject" => new RequestObjectBuilder(
                credentials,
                ClientId,
                Issuer,
                UtcNow,
                claims
            )
            {
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "AuthorizationResponse" => new AuthorizationResponseBuilder(
                credentials,
                Issuer,
                ClientId,
                UtcNow,
                claims
            )
            {
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            "StatusListToken" => new StatusListTokenBuilder(
                credentials,
                Issuer,
                "https://status.example/lists/1",
                new TokenStatusList(1),
                UtcNow.AddDays(1)
            )
            {
                AddKeyIdHeader = false,
                IncludeCertificateChain = true,
                ExtraSignatureHeaderClaims = HeaderClaims,
                StatusListReference = Reference,
            },
            _ => throw new ArgumentOutOfRangeException(nameof(profile), profile, null),
        };

    #region Build Tests

    [Theory]
    [InlineData("AccessToken")]
    [InlineData("ClientAssertion")]
    [InlineData("IntrospectionResponse")]
    [InlineData("LogoutToken")]
    [InlineData("SecurityEventToken")]
    [InlineData("RequestObject")]
    [InlineData("AuthorizationResponse")]
    [InlineData("StatusListToken")]
    public async Task Build_WhenTheSettingsOfTheBaseAreSet_PassesThemOn(string profile)
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["state"] = "af0ifjsldkj",
        };

        var parameters = CreateBuilder(profile, credentials, claims).Build();

        Assert.False(parameters.AddKeyIdHeader);
        Assert.True(parameters.IncludeCertificateChain);
        Assert.Same(Reference, parameters.StatusListReference);
        Assert.NotNull(parameters.ExtraSignatureHeaderClaims);
        var headerClaim = Assert.Single(parameters.ExtraSignatureHeaderClaims);
        Assert.Equal("thumbprint", headerClaim.Value);
    }

    [Theory]
    [InlineData("AccessToken")]
    [InlineData("ClientAssertion")]
    [InlineData("IntrospectionResponse")]
    [InlineData("LogoutToken")]
    [InlineData("SecurityEventToken")]
    [InlineData("RequestObject")]
    [InlineData("AuthorizationResponse")]
    public async Task Build_WhenAStatusIsSetAndTheClaimsHoldOne_ThrowsInvalidOperationException(
        string profile
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["state"] = "af0ifjsldkj",
            [JoseClaimNames.Payload.Status] = "active",
        };
        var builder = CreateBuilder(profile, credentials, claims);

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The claims hold the 'status' claim, which StatusListReference writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenNoStatusIsSet_WritesTheStatusClaimOfTheExtraClaims()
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
            ExtraPayloadClaims = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [JoseClaimNames.Payload.Status] = "active",
            },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("active", parameters.ExtraPayloadClaims[JoseClaimNames.Payload.Status]);
    }

    [Fact]
    public async Task Build_WhenTheSettingsOfTheBaseAreNotSet_PassesTheirDefaults()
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
        );

        var parameters = builder.Build();

        Assert.True(parameters.AddKeyIdHeader);
        Assert.False(parameters.IncludeCertificateChain);
        Assert.Null(parameters.ExtraSignatureHeaderClaims);
        Assert.Null(parameters.StatusListReference);
    }

    #endregion

    #region ExtraSignatureHeaderClaims Property Tests

    [Fact]
    public async Task ExtraSignatureHeaderClaims_WhenTheSourceChangesAfterItIsSet_KeepsTheClaimsGiven()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var headerClaims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["x5t#S256"] = "thumbprint",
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
            ExtraSignatureHeaderClaims = headerClaims,
        };

        headerClaims["jku"] = "https://keys.example";

        var kept = Assert.IsType<ReadOnlyDictionary<string, object>>(
            builder.ExtraSignatureHeaderClaims
        );
        var keptName = Assert.Single(kept.Keys);
        Assert.Equal("x5t#S256", keptName);
    }

    [Fact]
    public async Task ExtraSignatureHeaderClaims_WhenSet_KeepsTheCallersOrder()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var headerClaims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["zeta"] = 1,
            ["alpha"] = 2,
            ["mid"] = 3,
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
            ExtraSignatureHeaderClaims = headerClaims,
        };

        Assert.NotNull(builder.ExtraSignatureHeaderClaims);
        Assert.Equal(["zeta", "alpha", "mid"], builder.ExtraSignatureHeaderClaims.Keys);
    }

    #endregion
}
