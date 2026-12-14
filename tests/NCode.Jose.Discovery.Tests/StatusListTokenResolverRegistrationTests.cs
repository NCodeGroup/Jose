// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery.StatusLists;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Registration;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides tests for <see cref="StatusListTokenResolverRegistration"/> through the real composition.
/// </summary>
public class StatusListTokenResolverRegistrationTests
{
    /// <summary>
    /// The issuer of the tokens the tests encode.
    /// </summary>
    private const string Issuer = "https://issuer.example";

    /// <summary>
    /// The URI of the status list the tests' tokens reference.
    /// </summary>
    private const string ListUri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// Creates the discovery library's builder over an empty service collection.
    /// </summary>
    /// <returns>The builder.</returns>
    private static IServiceBuilder<DiscoveryLibrary> CreateBuilder()
    {
        var serviceCollection = new ServiceCollection();
        var jose = serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        return jose.AddDiscoveryLibrary();
    }

    /// <summary>
    /// Creates ES256 credentials over the given signing key.
    /// </summary>
    /// <param name="host">The test host that supplies the algorithms.</param>
    /// <param name="signingKey">The key that signs.</param>
    /// <returns>The credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(
        DiscoveryTestHost host,
        SecretKey signingKey
    )
    {
        var provider = host.Services.GetRequiredService<IAlgorithmCollectionProvider>();
        Assert.True(provider.Collection.TryGetSignatureAlgorithm("ES256", out var es256));
        return new JoseSigningCredentials(signingKey, es256);
    }

    /// <summary>
    /// Encodes a status list token whose first status is VALID and second INVALID, signed with the given key.
    /// </summary>
    /// <param name="host">The test host that supplies the encoder and the clock.</param>
    /// <param name="signingKey">The key that signs the token.</param>
    /// <param name="cancellationToken">A token that cancels the encoding.</param>
    /// <returns>The bytes of the token.</returns>
    private static async ValueTask<byte[]> EncodeListTokenAsync(
        DiscoveryTestHost host,
        SecretKey signingKey,
        CancellationToken cancellationToken
    )
    {
        var list = new TokenStatusList(1);
        list.Add(TokenStatuses.Valid);
        list.Add(TokenStatuses.Invalid);

        var credentials = CreateCredentials(host, signingKey);
        var now = host.TimeProvider.GetUtcNow();
        var builder = new StatusListTokenBuilder(
            credentials,
            Issuer,
            ListUri,
            list,
            now.AddHours(1)
        )
        {
            IssuedAt = now,
            TimeToLive = TimeSpan.FromMinutes(5),
        };
        var encoder = host.Services.GetRequiredService<IJwtEncoder>();
        var token = await encoder.EncodeAsync(builder.Build(), cancellationToken);
        return SecureEncoding.UTF8.GetBytes(token);
    }

    /// <summary>
    /// Encodes a token whose status claim references the given index of the status list.
    /// </summary>
    /// <param name="host">The test host that supplies the encoder and the clock.</param>
    /// <param name="signingKey">The key that signs the token.</param>
    /// <param name="index">The index of the token's status in the list.</param>
    /// <param name="cancellationToken">A token that cancels the encoding.</param>
    /// <returns>The compact serialization of the token.</returns>
    private static async ValueTask<string> EncodeReferencingTokenAsync(
        DiscoveryTestHost host,
        SecretKey signingKey,
        long index,
        CancellationToken cancellationToken
    )
    {
        var claims = new Dictionary<string, object>
        {
            ["status"] = new Dictionary<string, object>
            {
                ["status_list"] = new Dictionary<string, object>
                {
                    ["idx"] = index,
                    ["uri"] = ListUri,
                },
            },
        };
        var now = host.TimeProvider.GetUtcNow();
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = CreateCredentials(host, signingKey),
            Issuer = Issuer,
            IssuedAt = now,
            Expires = now.AddMinutes(5),
            ExtraPayloadClaims = claims,
        };
        var encoder = host.Services.GetRequiredService<IJwtEncoder>();
        return await encoder.EncodeAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Creates the 200 response that answers a fetch of a JWT status list token.
    /// </summary>
    /// <param name="token">The bytes of the token.</param>
    /// <returns>The response.</returns>
    private static HttpResponseMessage ListResponse(byte[] token)
    {
        var content = new ByteArrayContent(token);
        content.Headers.ContentType = new MediaTypeHeaderValue(StatusListToken.JwtMediaType);
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    }

    /// <summary>
    /// Validates a token's signature, issuer and status through the host's status list resolver.
    /// </summary>
    /// <param name="host">The test host that supplies the validator and the resolver.</param>
    /// <param name="signingKey">The key that verifies the token and the status list token.</param>
    /// <param name="token">The compact serialization of the token.</param>
    /// <param name="cancellationToken">A token that cancels the validation.</param>
    /// <returns>The result of the validation.</returns>
    private static async ValueTask<JwtValidationResult> ValidateAsync(
        DiscoveryTestHost host,
        SecretKey signingKey,
        string token,
        CancellationToken cancellationToken
    )
    {
        var listParameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseValidationKeys([signingKey])
            .ValidateStatusListToken(Issuer);
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseValidationKeys([signingKey])
            .ValidateIssuer(Issuer)
            .ValidateTokenStatus(host.StatusListResolver, listParameters);

        var validator = host.Services.GetRequiredService<IJwtValidator>();
        return await validator.ValidateAsync(token, parameters, cancellationToken);
    }

    #region AddStatusListTokenResolver Tests

    [Fact]
    public void AddStatusListTokenResolver_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var builder = CreateBuilder();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddStatusListTokenResolver(null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public async Task AddStatusListTokenResolver_WhenResolvedTwice_ReturnsOneDefaultResolver()
    {
        await using var host = new DiscoveryTestHost(configureStatusLists: static _ => { });

        var first = host.StatusListResolver;
        var second = host.StatusListResolver;

        Assert.IsType<DefaultStatusListTokenResolver>(first);
        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddStatusListTokenResolver_WhenMaxRedirectsIsTooLarge_TheStartFails()
    {
        await using var host = new DiscoveryTestHost(configureStatusLists: options =>
            options.MaxRedirects = 11
        );

        var exception = Assert.Throws<OptionsValidationException>(host.StartupValidator.Validate);

        Assert.Contains("MaxRedirects", exception.Message);
    }

    [Fact]
    public async Task AddStatusListTokenResolver_WhenTheListIsServed_ChecksTheStatusOfEachToken()
    {
        await using var host = new DiscoveryTestHost(configureStatusLists: static _ => { });
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var list = await EncodeListTokenAsync(host, signingKey, CancellationToken.None);
        host.Stub.Enqueue(ListResponse(list));
        var valid = await EncodeReferencingTokenAsync(host, signingKey, 0, CancellationToken.None);
        var revoked = await EncodeReferencingTokenAsync(
            host,
            signingKey,
            1,
            CancellationToken.None
        );

        var first = await ValidateAsync(host, signingKey, valid, CancellationToken.None);
        var second = await ValidateAsync(host, signingKey, revoked, CancellationToken.None);

        Assert.True(first.IsValid);
        Assert.False(second.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, second.FailureCode);
        Assert.Single(host.Stub.Requests);
    }

    [Fact]
    public async Task AddStatusListTokenResolver_WhenTheListIsNotFound_FailsAsUnavailableWithTheFetchFailure()
    {
        await using var host = new DiscoveryTestHost(configureStatusLists: static _ => { });
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        host.Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));
        var token = await EncodeReferencingTokenAsync(host, signingKey, 0, CancellationToken.None);

        var result = await ValidateAsync(host, signingKey, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
        var inner = Assert.IsType<DiscoveryException>(result.Exception.InnerException);
        Assert.Equal(DiscoveryFailureCodes.FetchFailed, inner.FailureCode);
    }

    #endregion
}
