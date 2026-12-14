// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643 decision 7.
public sealed class AccessTokenClaimExtensionsTests
{
    private static async ValueTask<DecodedJwt> DecodeAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = new JoseSigningCredentials(key, hs256),
        };
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(parameters, cancellationToken);
        var joseToken = provider.GetRequiredService<IJoseSerializer>().Parse(token);

        return new DecodedJwt(joseToken, JsonElement.Parse(payloadJson), key);
    }

    #region GetScopes Tests

    [Fact]
    public async Task GetScopes_WhenTheScopeHoldsThreeScopes_SplitsThemOnSpaces()
    {
        var decodedJwt = await DecodeAsync(
            """{"scope":"openid profile reademail"}""",
            CancellationToken.None
        );

        var scopes = decodedJwt.GetScopes();

        Assert.Equal(["openid", "profile", "reademail"], scopes);
    }

    [Fact]
    public async Task GetScopes_WhenTheTokenHasNoScope_ReturnsAnEmptyList()
    {
        var decodedJwt = await DecodeAsync("""{"sub":"alice"}""", CancellationToken.None);

        var scopes = decodedJwt.GetScopes();

        Assert.Empty(scopes);
    }

    [Fact]
    public async Task GetScopes_WhenTheScopeIsAnArray_ThrowsInvalidOperationException()
    {
        var decodedJwt = await DecodeAsync(
            """{"scope":["openid","profile"]}""",
            CancellationToken.None
        );

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetScopes());
    }

    [Fact]
    public void GetScopes_WhenTheTokenIsNull_ThrowsArgumentNullException()
    {
        DecodedJwt decodedJwt = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => decodedJwt.GetScopes());

        Assert.Equal("decodedJwt", exception.ParamName);
    }

    #endregion
}
