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

public class SecureAuthorizationRequestsAndResponsesSamples
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";
    private const string ClientKeyId = "client-key-1";
    private const string ServerKeyId = "server-key-1";
    private const string ResponseType = "code";
    private const string RedirectUri = "https://client.example.org/cb";
    private const string State = "af0ifjsldkj";
    private const string AuthorizationCode = "SplxlOBeZQQYbYS6WxSbIA";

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
    /// Gets the algorithms the provider registers.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <returns>The algorithm collection.</returns>
    private static IAlgorithmCollection GetAlgorithms(ServiceProvider provider) =>
        provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    /// <summary>
    /// Gets the ES256 signature algorithm, which fails the test when it is not registered.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <returns>The signature algorithm.</returns>
    private static SignatureAlgorithm GetEs256(ServiceProvider provider)
    {
        if (!GetAlgorithms(provider).TryGetSignatureAlgorithm("ES256", out var es256))
            Assert.Fail("ES256 is not registered.");
        return es256;
    }

    /// <summary>
    /// Creates an ES256 key pair.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <param name="keyId">The key identifier of both keys.</param>
    /// <returns>The private key that signs and the public key that verifies.</returns>
    private static (SecretKey PrivateKey, SecretKey PublicKey) CreateSigningKeys(
        ServiceProvider provider,
        string keyId
    )
    {
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = keyId };
        return (
            keyFactory.CreateEcc(metadata, ecdsa),
            keyFactory.CreateEccPublicKey(metadata, ecdsa)
        );
    }

    /// <summary>
    /// Creates the ECDH P-256 key of the authorization server, which encrypts request objects and decrypts them.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The key.</returns>
    private static SecretKey CreateEncryptionKey(ServiceProvider provider)
    {
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return keyFactory.CreateEcc(
            new KeyMetadata { KeyId = "server-encryption-key" },
            ecdh
        );
    }

    /// <summary>
    /// Creates a signed request object for the client and the authorization server of the samples.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="clientKey">The private key of the client.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact request object.</returns>
    private static ValueTask<string> CreateRequestObjectAsync(
        ServiceProvider provider,
        SecretKey clientKey,
        CancellationToken cancellationToken
    )
    {
        var builder = new RequestObjectBuilder(
            new JoseSigningCredentials(clientKey, GetEs256(provider)),
            ClientId,
            ServerIssuer,
            TimeProvider.System.GetUtcNow(),
            new Dictionary<string, object>
            {
                [AuthorizationParameterNames.ResponseType] = ResponseType,
                [AuthorizationParameterNames.RedirectUri] = RedirectUri,
                ["scope"] = "openid",
                [AuthorizationParameterNames.State] = State,
                ["nonce"] = "n-0S6_WzA2Mj",
            }
        );
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    /// <summary>
    /// Creates a signed authorization response for the authorization server and the client of the samples.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="serverKey">The private key of the authorization server.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact authorization response.</returns>
    private static ValueTask<string> CreateResponseAsync(
        ServiceProvider provider,
        SecretKey serverKey,
        CancellationToken cancellationToken
    )
    {
        var builder = new AuthorizationResponseBuilder(
            new JoseSigningCredentials(serverKey, GetEs256(provider)),
            ServerIssuer,
            ClientId,
            TimeProvider.System.GetUtcNow(),
            new Dictionary<string, object>
            {
                [AuthorizationParameterNames.Code] = AuthorizationCode,
                [AuthorizationParameterNames.State] = State,
            }
        );
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    [Fact]
    public async Task SiteRequestObjectCreateSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var es256 = GetEs256(provider);
        var (clientKey, _) = CreateSigningKeys(provider, ClientKeyId);
        var timeProvider = TimeProvider.System;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteRequestObjectCreate
        var builder = new RequestObjectBuilder(
            new JoseSigningCredentials(clientKey, es256),
            clientId: "s6BhdRkqt3",
            authorizationServerIssuer: "https://server.example.com",
            issuedAt: timeProvider.GetUtcNow(),
            requestParameters: new Dictionary<string, object>
            {
                [AuthorizationParameterNames.ResponseType] = "code",
                [AuthorizationParameterNames.RedirectUri] =
                    "https://client.example.org/cb",
                ["scope"] = "openid",
                [AuthorizationParameterNames.State] = "af0ifjsldkj",
                ["nonce"] = "n-0S6_WzA2Mj",
            }
        );
        var requestObject = await jwtIssuer.IssueAsync(
            builder.Build(),
            cancellationToken
        );

        var query = new Dictionary<string, string>
        {
            ["client_id"] = "s6BhdRkqt3",
            [AuthorizationParameterNames.Request] = requestObject,
        };
        // end-snippet

        Assert.Equal(3, query[AuthorizationParameterNames.Request].Split('.').Length);
    }

    [Fact]
    public async Task SiteRequestObjectValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, publicKey) = CreateSigningKeys(provider, ClientKeyId);
        var query = new Dictionary<string, string>
        {
            ["client_id"] = ClientId,
            [AuthorizationParameterNames.Request] = await CreateRequestObjectAsync(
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

        // begin-snippet: SiteRequestObjectValidate
        var clientId = query["client_id"];
        if (!clients.TryGetValue(clientId, out var clientKeys))
            throw new InvalidOperationException("unauthorized_client");

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys(clientKeys)
            .ValidateRequestObject(clientId, "https://server.example.com");

        var result = await validator.ValidateAsync(
            query[AuthorizationParameterNames.Request],
            parameters,
            cancellationToken
        );
        if (!result.IsValid)
            throw new InvalidOperationException(
                $"invalid_request_object: {result.FailureCode}"
            );

        var requestObject = result.DecodedJwt;
        var responseType = requestObject.GetResponseType();
        var redirectUri = requestObject.GetRedirectUri();
        var state = requestObject.GetState();
        // end-snippet

        Assert.Equal(ResponseType, responseType);
        Assert.Equal(RedirectUri, redirectUri);
        Assert.Equal(State, state);
    }

    [Fact]
    public async Task SiteRequestObjectEncryptSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var es256 = GetEs256(provider);
        var algorithms = GetAlgorithms(provider);
        if (!algorithms.TryGetKeyManagementAlgorithm("ECDH-ES", out var ecdhEs))
            Assert.Fail("ECDH-ES is not registered.");
        if (
            !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
        )
            Assert.Fail("A256GCM is not registered.");
        var (clientKey, clientPublicKey) = CreateSigningKeys(provider, ClientKeyId);
        var serverKey = CreateEncryptionKey(provider);
        var timeProvider = TimeProvider.System;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteRequestObjectEncrypt
        var builder = new RequestObjectBuilder(
            new JoseSigningCredentials(clientKey, es256),
            clientId: "s6BhdRkqt3",
            authorizationServerIssuer: "https://server.example.com",
            issuedAt: timeProvider.GetUtcNow(),
            requestParameters: new Dictionary<string, object>
            {
                [AuthorizationParameterNames.ResponseType] = "code",
                [AuthorizationParameterNames.RedirectUri] =
                    "https://client.example.org/cb",
            }
        )
        {
            EncryptionCredentials = new JoseEncryptionCredentials(
                serverKey,
                ecdhEs,
                a256Gcm
            ),
        };
        var requestObject = await jwtIssuer.IssueAsync(
            builder.Build(),
            cancellationToken
        );

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
            ValidKeyManagementAlgorithms = ["ECDH-ES"],
            ValidContentEncryptionAlgorithms = ["A256GCM"],
        }
            .UseValidationKeys([clientPublicKey])
            .UseDecryptionKeys([serverKey])
            .ValidateRequestObject("s6BhdRkqt3", "https://server.example.com");
        var result = await validator.ValidateAsync(
            requestObject,
            parameters,
            cancellationToken
        );
        // end-snippet

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task SiteRequestObjectRefusedSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (privateKey, publicKey) = CreateSigningKeys(provider, ClientKeyId);
        var now = TimeProvider.System.GetUtcNow();
        var requestObjectForAnotherClient = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
                {
                    TokenType = "oauth-authz-req+jwt",
                    SigningCredentials = new JoseSigningCredentials(
                        privateKey,
                        GetEs256(provider)
                    ),
                    Issuer = ClientId,
                    Audiences = [ServerIssuer],
                    IssuedAt = now,
                    Expires = now.AddMinutes(5),
                    ExtraPayloadClaims = new Dictionary<string, object>
                    {
                        ["client_id"] = "other-client",
                        [AuthorizationParameterNames.ResponseType] = ResponseType,
                    },
                },
                CancellationToken.None
            );
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([publicKey])
            .ValidateRequestObject(ClientId, ServerIssuer);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteRequestObjectRefused
        var result = await validator.ValidateAsync(
            requestObjectForAnotherClient,
            parameters,
            cancellationToken
        );
        var refusedForItsClientId =
            result.FailureCode == JwtValidationFailureCodes.InvalidClientId;
        // end-snippet

        Assert.True(refusedForItsClientId);
    }

    [Fact]
    public async Task SiteAuthorizationResponseCreateSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var es256 = GetEs256(provider);
        var (serverKey, _) = CreateSigningKeys(provider, ServerKeyId);
        var timeProvider = TimeProvider.System;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteAuthorizationResponseCreate
        var builder = new AuthorizationResponseBuilder(
            new JoseSigningCredentials(serverKey, es256),
            issuer: "https://server.example.com",
            clientId: "s6BhdRkqt3",
            issuedAt: timeProvider.GetUtcNow(),
            responseParameters: new Dictionary<string, object>
            {
                [AuthorizationParameterNames.Code] = "SplxlOBeZQQYbYS6WxSbIA",
                [AuthorizationParameterNames.State] = "af0ifjsldkj",
            }
        );
        var response = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);

        var redirect = $"https://client.example.org/cb?response={response}";
        // end-snippet

        Assert.StartsWith(
            "https://client.example.org/cb?response=",
            redirect,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task SiteAuthorizationResponseValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (serverPrivateKey, serverPublicKey) = CreateSigningKeys(
            provider,
            ServerKeyId
        );
        var response = await CreateResponseAsync(
            provider,
            serverPrivateKey,
            CancellationToken.None
        );
        const string sentState = State;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteAuthorizationResponseValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseValidationKeys([serverPublicKey])
            .ValidateAuthorizationResponse("https://server.example.com", "s6BhdRkqt3");

        var result = await validator.ValidateAsync(
            response,
            parameters,
            cancellationToken
        );
        if (!result.IsValid)
            throw new InvalidOperationException(
                $"invalid_authorization_response: {result.FailureCode}"
            );

        var decodedResponse = result.DecodedJwt;
        if (decodedResponse.GetState() != sentState)
            throw new InvalidOperationException("state_mismatch");
        if (decodedResponse.GetError() is { } error)
            throw new InvalidOperationException($"authorization_error: {error}");

        var code = decodedResponse.GetCode();
        // end-snippet

        Assert.Equal(AuthorizationCode, code);
    }
}
