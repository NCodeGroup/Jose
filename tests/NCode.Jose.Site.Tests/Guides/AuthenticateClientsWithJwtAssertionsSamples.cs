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

public class AuthenticateClientsWithJwtAssertionsSamples
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";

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
    /// Gets a signature algorithm, which fails the test when it is not registered.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="algorithmName">The name of the signature algorithm.</param>
    /// <returns>The signature algorithm.</returns>
    private static SignatureAlgorithm GetAlgorithm(
        ServiceProvider provider,
        string algorithmName
    )
    {
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm))
            Assert.Fail($"{algorithmName} is not registered.");
        return algorithm;
    }

    /// <summary>
    /// Creates the ES256 key pair of a client.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The private key that signs assertions and the public key that verifies them.</returns>
    private static (SecretKey PrivateKey, SecretKey PublicKey) CreateClientKeys(
        ServiceProvider provider
    )
    {
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = "client-key-1" };
        return (
            keyFactory.CreateEcc(metadata, ecdsa),
            keyFactory.CreateEccPublicKey(metadata, ecdsa)
        );
    }

    /// <summary>
    /// Creates a <c>private_key_jwt</c> client assertion for the client and the authorization server of the samples.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="privateKey">The private key of the client.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact client assertion.</returns>
    private static ValueTask<string> CreateAssertionAsync(
        ServiceProvider provider,
        SecretKey privateKey,
        CancellationToken cancellationToken
    )
    {
        var credentials = new JoseSigningCredentials(
            privateKey,
            GetAlgorithm(provider, "ES256")
        );
        var builder = new ClientAssertionBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            TimeProvider.System.GetUtcNow()
        );
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    [Fact]
    public async Task SiteClientAssertionCreateSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var es256 = GetAlgorithm(provider, "ES256");
        var (clientKey, _) = CreateClientKeys(provider);
        var timeProvider = TimeProvider.System;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteClientAssertionCreate
        var builder = new ClientAssertionBuilder(
            new JoseSigningCredentials(clientKey, es256),
            clientId: "s6BhdRkqt3",
            authorizationServerIssuer: "https://server.example.com",
            issuedAt: timeProvider.GetUtcNow()
        );
        var clientAssertion = await jwtIssuer.IssueAsync(
            builder.Build(),
            cancellationToken
        );

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = ClientAssertionTypes.JwtBearer,
            ["client_assertion"] = clientAssertion,
        };
        // end-snippet

        Assert.Equal(
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            form["client_assertion_type"]
        );
        Assert.Equal(3, form["client_assertion"].Split('.').Length);
    }

    [Fact]
    public async Task SiteClientAssertionValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, publicKey) = CreateClientKeys(provider);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = ClientAssertionTypes.JwtBearer,
            ["client_assertion"] = await CreateAssertionAsync(
                provider,
                privateKey,
                CancellationToken.None
            ),
        };
        var clients = new Dictionary<string, SecretKey[]>(StringComparer.Ordinal)
        {
            [ClientId] = [publicKey],
        };
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteClientAssertionValidate
        var assertion = form["client_assertion"];
        if (
            !string.Equals(
                form["client_assertion_type"],
                ClientAssertionTypes.JwtBearer,
                StringComparison.Ordinal
            )
            || !UnverifiedJwt.TryReadIssuer(assertion, out var clientId)
            || !clients.TryGetValue(clientId, out var clientKeys)
        )
            throw new UnauthorizedAccessException("invalid_client");

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys(clientKeys)
            .ValidateClientAssertion(clientId, "https://server.example.com")
            .ValidateTokenReplay();

        var result = await validator.ValidateAsync(
            assertion,
            parameters,
            cancellationToken
        );
        if (!result.IsValid)
            throw new UnauthorizedAccessException(
                $"invalid_client: {result.FailureCode}"
            );
        // end-snippet

        Assert.Equal(ClientId, clientId);
    }

    [Fact]
    public async Task SiteClientAssertionReplayedSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, publicKey) = CreateClientKeys(provider);
        var assertion = await CreateAssertionAsync(
            provider,
            privateKey,
            CancellationToken.None
        );
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([publicKey])
            .ValidateClientAssertion(ClientId, ServerIssuer)
            .ValidateTokenReplay();
        var cancellationToken = CancellationToken.None;
        var first = await validator.ValidateAsync(
            assertion,
            parameters,
            cancellationToken
        );
        Assert.True(first.IsValid, first.Exception?.Message);

        // begin-snippet: SiteClientAssertionReplayed
        var result = await validator.ValidateAsync(
            assertion,
            parameters,
            cancellationToken
        );
        var refusedAsReplayed =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.TokenReplayed;
        // end-snippet

        Assert.True(refusedAsReplayed);
    }

    [Fact]
    public async Task SiteClientAssertionSecretSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var hs256 = GetAlgorithm(provider, "HS256");
        var clientSecret = "kDjoA8iB5yqfSE2v3Fx1Nq7eQ0cW6gT9hZ4uL2mR8pY";
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteClientAssertionSecret
        var secretKey = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "s6BhdRkqt3" },
            clientSecret.AsSpan()
        );
        var builder = new ClientAssertionBuilder(
            new JoseSigningCredentials(secretKey, hs256),
            clientId: "s6BhdRkqt3",
            authorizationServerIssuer: "https://server.example.com",
            issuedAt: TimeProvider.System.GetUtcNow()
        );
        var clientAssertion = await jwtIssuer.IssueAsync(
            builder.Build(),
            cancellationToken
        );

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([secretKey])
            .ValidateClientAssertion("s6BhdRkqt3", "https://server.example.com")
            .ValidateTokenReplay();
        var result = await validator.ValidateAsync(
            clientAssertion,
            parameters,
            cancellationToken
        );
        // end-snippet

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task SiteClientAssertionRefusedSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, publicKey) = CreateClientKeys(provider);
        var now = TimeProvider.System.GetUtcNow();
        var assertionForTheTokenEndpoint = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
                {
                    TokenType = "client-authentication+jwt",
                    SigningCredentials = new JoseSigningCredentials(
                        privateKey,
                        GetAlgorithm(provider, "ES256")
                    ),
                    Issuer = ClientId,
                    Audiences = ["https://server.example.com/token"],
                    IssuedAt = now,
                    Expires = now.AddMinutes(1),
                    ExtraPayloadClaims = new Dictionary<string, object>
                    {
                        ["sub"] = ClientId,
                        ["jti"] = "dbe39bf3a3ba4238",
                    },
                },
                CancellationToken.None
            );
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([publicKey])
            .ValidateClientAssertion(ClientId, ServerIssuer);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteClientAssertionRefused
        var result = await validator.ValidateAsync(
            assertionForTheTokenEndpoint,
            parameters,
            cancellationToken
        );
        var refusedForItsAudience =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.InvalidAudience;
        // end-snippet

        Assert.True(refusedForItsAudience);
    }
}
