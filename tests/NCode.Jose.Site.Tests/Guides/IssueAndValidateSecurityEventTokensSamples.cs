// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class IssueAndValidateSecurityEventTokensSamples
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";
    private const string Receiver = "https://receiver.example.com";

    // The SiteSecurityEventIssue and SiteSecurityEventValidate snippets write this URI
    // themselves, so that each published sample stands alone.
    private const string AccountDisabled =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

    /// <summary>
    /// Creates a service provider with the secrets, JOSE and JWT libraries.
    /// </summary>
    /// <returns>The service provider; the caller disposes it.</returns>
    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Gets the ES256 signature algorithm, which fails the test when it is not registered.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <returns>The signature algorithm.</returns>
    private static SignatureAlgorithm GetEs256(ServiceProvider provider)
    {
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            Assert.Fail("ES256 is not registered.");
        return es256;
    }

    /// <summary>
    /// Creates the ES256 key pair of the issuer.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The private key that signs tokens and the public key that verifies them.</returns>
    private static (SecretKey PrivateKey, SecretKey PublicKey) CreateIssuerKeys(
        ServiceProvider provider
    )
    {
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = "issuer-key-1" };
        return (
            keyFactory.CreateEcc(metadata, ecdsa),
            keyFactory.CreateEccPublicKey(metadata, ecdsa)
        );
    }

    /// <summary>
    /// Issues a security event token of the account-disabled event from the issuer to the receiver.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="privateKey">The private key of the issuer.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact token.</returns>
    private static ValueTask<string> IssueSecurityEventTokenAsync(
        ServiceProvider provider,
        SecretKey privateKey,
        CancellationToken cancellationToken
    )
    {
        var events = new Dictionary<string, IReadOnlyDictionary<string, object>>
        {
            [AccountDisabled] = new Dictionary<string, object>
            {
                ["reason"] = "hijacking",
            },
        };
        var builder = new SecurityEventTokenBuilder(
            new JoseSigningCredentials(privateKey, GetEs256(provider)),
            Issuer,
            [Receiver],
            TimeProvider.System.GetUtcNow(),
            events
        );
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    /// <summary>
    /// Issues a logout token for a subject and a session from the issuer to the client.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="privateKey">The private key of the issuer.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact token.</returns>
    private static ValueTask<string> IssueLogoutTokenAsync(
        ServiceProvider provider,
        SecretKey privateKey,
        CancellationToken cancellationToken
    )
    {
        var builder = new LogoutTokenBuilder(
            new JoseSigningCredentials(privateKey, GetEs256(provider)),
            Issuer,
            ClientId,
            TimeProvider.System.GetUtcNow()
        )
        {
            Subject = "248289761001",
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    /// <summary>
    /// Issues a logout token that carries a <c>nonce</c>, which the builder refuses to write, as a forger would make it.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="privateKey">The private key of the issuer.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact token.</returns>
    private static ValueTask<string> IssueLogoutTokenWithANonceAsync(
        ServiceProvider provider,
        SecretKey privateKey,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        var encodingParameters = new JwtIssuanceParameters
        {
            TokenType = "logout+jwt",
            SigningCredentials = new JoseSigningCredentials(
                privateKey,
                GetEs256(provider)
            ),
            Issuer = Issuer,
            Audiences = [ClientId],
            IssuedAt = now,
            Expires = now.AddMinutes(2),
            ExtraPayloadClaims = new Dictionary<string, object>
            {
                ["jti"] = "bWJq",
                ["sid"] = "08a5019c-17e1-4977-8f42-65a12843ea02",
                ["nonce"] = "n-0S6_WzA2Mj",
                ["events"] = new Dictionary<string, object>
                {
                    [SecurityEventTypes.BackChannelLogout] =
                        new Dictionary<string, object>(),
                },
            },
        };
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(encodingParameters, cancellationToken);
    }

    [Fact]
    public async Task SiteSecurityEventIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var es256 = GetEs256(provider);
        var (issuerKey, _) = CreateIssuerKeys(provider);
        var timeProvider = TimeProvider.System;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSecurityEventIssue
        var builder = new SecurityEventTokenBuilder(
            new JoseSigningCredentials(issuerKey, es256),
            issuer: "https://server.example.com",
            audiences: ["https://receiver.example.com"],
            issuedAt: timeProvider.GetUtcNow(),
            events: new Dictionary<string, IReadOnlyDictionary<string, object>>
            {
                ["https://schemas.openid.net/secevent/risc/event-type/account-disabled"] =
                    new Dictionary<string, object> { ["reason"] = "hijacking" },
            }
        )
        {
            SubjectIdentifier = new Dictionary<string, object>
            {
                ["format"] = "email",
                ["email"] = "user@example.com",
            },
            TransactionId = "8675309",
        };
        var securityEventToken = await jwtIssuer.IssueAsync(
            builder.Build(),
            cancellationToken
        );
        // end-snippet

        Assert.Equal(3, securityEventToken.Split('.').Length);
    }

    [Fact]
    public async Task SiteSecurityEventValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, issuerKey) = CreateIssuerKeys(provider);
        var securityEventToken = await IssueSecurityEventTokenAsync(
            provider,
            privateKey,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSecurityEventValidate
        const string accountDisabled =
            "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([issuerKey])
            .ValidateSecurityEventToken(
                issuer: "https://server.example.com",
                audience: "https://receiver.example.com",
                options => options.RequiredEventTypes = [accountDisabled]
            );

        var result = await validator.ValidateAsync(
            securityEventToken,
            parameters,
            cancellationToken
        );
        if (
            result.DecodedJwt is not { } decodedJwt
            || !decodedJwt.TryGetSecurityEvent(accountDisabled, out var accountEvent)
        )
            throw new InvalidOperationException(result.FailureCode);

        var reason = accountEvent.GetProperty("reason").GetString();
        // end-snippet

        Assert.Equal("hijacking", reason);
    }

    [Fact]
    public async Task SiteLogoutTokenIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var es256 = GetEs256(provider);
        var (issuerKey, _) = CreateIssuerKeys(provider);
        var timeProvider = TimeProvider.System;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteLogoutTokenIssue
        var builder = new LogoutTokenBuilder(
            new JoseSigningCredentials(issuerKey, es256),
            issuer: "https://server.example.com",
            clientId: "s6BhdRkqt3",
            issuedAt: timeProvider.GetUtcNow()
        )
        {
            Subject = "248289761001",
            SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
        };
        var logoutToken = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);
        // end-snippet

        Assert.Equal(3, logoutToken.Split('.').Length);
    }

    [Fact]
    public async Task SiteLogoutTokenValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, issuerKey) = CreateIssuerKeys(provider);
        var logoutToken = await IssueLogoutTokenAsync(
            provider,
            privateKey,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteLogoutTokenValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([issuerKey])
            .ValidateLogoutToken("https://server.example.com", "s6BhdRkqt3")
            .ValidateTokenReplay();

        var result = await validator.ValidateAsync(
            logoutToken,
            parameters,
            cancellationToken
        );
        if (result.DecodedJwt is not { } decodedJwt)
            throw new InvalidOperationException($"400 Bad Request: {result.FailureCode}");

        var sessionId = decodedJwt.GetSessionId();
        var subject = decodedJwt.Payload.GetProperty("sub").GetString();
        // end-snippet

        Assert.Equal("08a5019c-17e1-4977-8f42-65a12843ea02", sessionId);
        Assert.Equal("248289761001", subject);
    }

    [Fact]
    public async Task SiteLogoutTokenRefusedSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, issuerKey) = CreateIssuerKeys(provider);
        var tokenWithANonce = await IssueLogoutTokenWithANonceAsync(
            provider,
            privateKey,
            CancellationToken.None
        );
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([issuerKey])
            .ValidateLogoutToken(Issuer, ClientId);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteLogoutTokenRefused
        var result = await validator.ValidateAsync(
            tokenWithANonce,
            parameters,
            cancellationToken
        );
        var refusedForItsNonce =
            result.FailureCode == JwtValidationFailureCodes.ProhibitedClaim;
        // end-snippet

        Assert.True(refusedForItsNonce);
    }
}
