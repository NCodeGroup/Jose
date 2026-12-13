// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides unit tests for the <see cref="JwtValidationParametersDiscoveryExtensions"/> class.
/// </summary>
public class JwtValidationParametersDiscoveryExtensionsTests
{
    private const string Issuer = "https://issuer.example";

    private static async ValueTask<string> EncodeAsync(
        DiscoveryTestHost host,
        SecretKey signingKey,
        CancellationToken cancellationToken
    )
    {
        var provider = host.Services.GetRequiredService<IAlgorithmCollectionProvider>();
        Assert.True(provider.Collection.TryGetSignatureAlgorithm("ES256", out var es256));

        var now = host.TimeProvider.GetUtcNow();
        var encoder = host.Services.GetRequiredService<IJwtEncoder>();
        return await encoder.EncodeAsync(
            new JwtEncodingParameters
            {
                SigningCredentials = new JoseSigningCredentials(signingKey, es256),
                Issuer = Issuer,
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims = [new Claim("sub", "alice")],
            },
            cancellationToken
        );
    }

    private static async ValueTask<JwtValidationResult> ValidateAsync(
        DiscoveryTestHost host,
        string token,
        CancellationToken cancellationToken
    )
    {
        var validator = host.Services.GetRequiredService<IJwtValidator>();
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseJsonWebKeySetSource(host.Source)
            .ValidateIssuer(Issuer);
        return await validator.ValidateAsync(token, parameters, cancellationToken);
    }

    #region UseJsonWebKeySetSource Tests

    [Fact]
    public void UseJsonWebKeySetSource_WhenTheSourceIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        Assert.Throws<ArgumentNullException>(() => parameters.UseJsonWebKeySetSource(null!));
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenCalled_SetsTheResolverAndReturnsTheParameters()
    {
        await using var host = new DiscoveryTestHost();
        var parameters = new JwtValidationParameters();

        var result = parameters.UseJsonWebKeySetSource(host.Source);

        Assert.Same(parameters, result);
        Assert.NotNull(parameters.ResolveValidationKeysAsync);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSetServesTheSigningKey_ValidatesTheToken()
    {
        await using var host = new DiscoveryTestHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, signingKey);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateAsync(host, token, CancellationToken.None);

        Assert.True(result.IsValid);
        Assert.Single(host.Stub.Requests);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheTokenNamesAKeyThatARefreshAdds_ValidatesWithTwoRequests()
    {
        await using var host = new DiscoveryTestHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        var firstSet = DiscoveryTestKeys.CreateKeySet(host.Services, key1);
        var secondSet = DiscoveryTestKeys.CreateKeySet(host.Services, key1, key2);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(firstSet));
        host.Stub.Enqueue(StubHttpMessageHandler.Json(secondSet));
        var firstToken = await EncodeAsync(host, key1, CancellationToken.None);
        var secondToken = await EncodeAsync(host, key2, CancellationToken.None);

        var first = await ValidateAsync(host, firstToken, CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromSeconds(30));
        var second = await ValidateAsync(host, secondToken, CancellationToken.None);

        Assert.True(first.IsValid);
        Assert.True(second.IsValid);
        Assert.Equal(2, host.Stub.Requests.Count);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSetHoldsNoKeyOfTheTokensKeyId_FailsWithKeyNotFound()
    {
        await using var host = new DiscoveryTestHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, key2);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));
        var token = await EncodeAsync(host, key1, CancellationToken.None);

        var result = await ValidateAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSourceCannotFetchTheSet_FailsWithFetchFailed()
    {
        await using var host = new DiscoveryTestHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        host.Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(DiscoveryFailureCodes.FetchFailed, result.FailureCode);
        var exception = Assert.IsType<JwtValidationException>(result.Exception);
        Assert.IsType<DiscoveryException>(exception.InnerException);
    }

    #endregion
}
