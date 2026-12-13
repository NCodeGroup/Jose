// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Tests;

public class JsonWebKeySetEndpointRouteBuilderExtensionsTests
{
    private const string Pattern = "/jwks";

    private static WebApplication BuildApp()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Services.AddSecretsLibrary().AddJoseLibrary();
        return builder.Build();
    }

    private static IEnumerable<SecretKey> CreateOneKey(IServiceProvider services) =>
        [JsonWebKeySetTestHost.CreateEccKey(services, new KeyMetadata { KeyId = "ec-1" })];

    private static RouteEndpoint FindEndpoint(IEndpointRouteBuilder endpoints) =>
        endpoints
            .DataSources.SelectMany(source => source.Endpoints)
            .OfType<RouteEndpoint>()
            .Single(endpoint => endpoint.RoutePattern.RawText == Pattern);

    #region MapJsonWebKeySet Tests

    [Theory]
    [InlineData(-1L)]
    [InlineData(TimeSpan.TicksPerDay + 1)]
    public async Task MapJsonWebKeySet_WhenTheCacheMaxAgeIsOutOfRange_Throws(long ticks)
    {
        await using var app = BuildApp();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            app.MapJsonWebKeySet(Pattern, options =>
                options.CacheMaxAge = TimeSpan.FromTicks(ticks)
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(0L, "max-age=0")]
    [InlineData(TimeSpan.TicksPerDay, "max-age=86400")]
    public async Task MapJsonWebKeySet_WhenTheCacheMaxAgeIsWithinItsBounds_SendsIt(
        long ticks,
        string expected
    )
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            CreateOneKey,
            options => options.CacheMaxAge = TimeSpan.FromTicks(ticks),
            CancellationToken.None
        );

        using var response = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(expected, response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenThePatternIsNull_Throws()
    {
        await using var app = BuildApp();

        var exception = Assert.Throws<ArgumentNullException>(() => app.MapJsonWebKeySet(null!));

        Assert.Equal("pattern", exception.ParamName);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenThePatternIsEmpty_Throws()
    {
        await using var app = BuildApp();

        var exception = Assert.Throws<ArgumentException>(() => app.MapJsonWebKeySet(string.Empty));

        Assert.Equal("pattern", exception.ParamName);
    }

    [Fact]
    public void MapJsonWebKeySet_WhenTheEndpointsAreNull_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((IEndpointRouteBuilder)null!).MapJsonWebKeySet(Pattern)
        );

        Assert.Equal("endpoints", exception.ParamName);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenTheJoseLibraryIsNotRegistered_Throws()
    {
        await using var app = WebApplication.CreateSlimBuilder().Build();

        Assert.Throws<InvalidOperationException>(() => app.MapJsonWebKeySet(Pattern));
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenMapped_AcceptsGetAndHeadOnly()
    {
        await using var app = BuildApp();

        app.MapJsonWebKeySet(Pattern);

        var metadata = FindEndpoint(app).Metadata.GetMetadata<IHttpMethodMetadata>();
        Assert.NotNull(metadata);
        Assert.Equal(["GET", "HEAD"], metadata.HttpMethods);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenMapped_AddsNoCorsOrAuthorizationRule()
    {
        await using var app = BuildApp();

        app.MapJsonWebKeySet(Pattern);

        var metadata = FindEndpoint(app).Metadata;
        Assert.Null(metadata.GetMetadata<ICorsMetadata>());
        Assert.Null(metadata.GetMetadata<IAuthorizeData>());
        Assert.Null(metadata.GetMetadata<IAllowAnonymous>());
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenRequested_AnswersTheSetAsItsMediaType()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            CreateOneKey,
            _ => { },
            CancellationToken.None
        );

        using var response = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/jwk-set+json", response.Content.Headers.ContentType?.ToString());
        var body = await response.Content.ReadAsStringAsync(CancellationToken.None);
        var key = Assert.Single(JsonWebKeySet.Parse(body).Keys);
        Assert.Equal("ec-1", key.KeyId);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenNoProviderIsSet_PublishesTheRegisteredKeys()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSecretsLibrary().AddJoseLibrary();
        builder.Services.AddSingleton<ISecretKeyCollectionProvider>(services =>
            services
                .GetRequiredService<ISecretKeyCollectionProviderFactory>()
                .CreateStatic([
                    JsonWebKeySetTestHost.CreateEccKey(
                        services,
                        new KeyMetadata { KeyId = "registered" }
                    ),
                ])
        );
        await using var app = builder.Build();
        app.MapJsonWebKeySet(Pattern);
        await app.StartAsync(CancellationToken.None);

        using var client = app.GetTestClient();
        using var response = await client.GetAsync(Pattern, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(CancellationToken.None);
        var key = Assert.Single(JsonWebKeySet.Parse(body).Keys);
        Assert.Equal("registered", key.KeyId);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenTheCacheMaxAgeIsSet_SendsItsWholeSeconds()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            CreateOneKey,
            options => options.CacheMaxAge = TimeSpan.FromMilliseconds(90_900),
            CancellationToken.None
        );

        using var response = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);

        Assert.Equal("max-age=90", response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenHead_SendsTheHeadersWithoutTheBody()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            CreateOneKey,
            _ => { },
            CancellationToken.None
        );

        using var get = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);
        using var head = await host.SendAsync(HttpMethod.Head, null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, head.StatusCode);
        Assert.NotNull(get.Headers.ETag);
        Assert.Equal(get.Headers.ETag.ToString(), head.Headers.ETag?.ToString());
        var body = await head.Content.ReadAsByteArrayAsync(CancellationToken.None);
        Assert.Empty(body);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenPosted_AnswersMethodNotAllowed()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            CreateOneKey,
            _ => { },
            CancellationToken.None
        );

        using var response = await host.SendAsync(HttpMethod.Post, null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenTheKeysAreAsymmetricAndSymmetric_PublishesThePublicHalvesOfTheAsymmetricOnes()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            services =>
                [
                    JsonWebKeySetTestHost.CreateEccKey(
                        services,
                        new KeyMetadata { KeyId = "ec-1" }
                    ),
                    JsonWebKeySetTestHost.CreateRsaKey(services, "rsa-1"),
                    JsonWebKeySetTestHost.CreateSymmetricKey(services, "oct-1"),
                ],
            _ => { },
            CancellationToken.None
        );

        using var response = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);

        var body = await response.Content.ReadAsStringAsync(CancellationToken.None);
        var keyIds = JsonWebKeySet.Parse(body).Keys.Select(key => key.KeyId).Order();
        Assert.Equal(new[] { "ec-1", "rsa-1" }, keyIds);
        Assert.DoesNotContain("\"d\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("\"p\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("\"oct\"", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenAKeyHasExpired_LeavesItOut()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            services =>
                [
                    JsonWebKeySetTestHost.CreateEccKey(
                        services,
                        new KeyMetadata { KeyId = "current" }
                    ),
                    JsonWebKeySetTestHost.CreateEccKey(
                        services,
                        new KeyMetadata
                        {
                            KeyId = "expired",
                            ExpiresWhen = JsonWebKeySetTestHost.StartTime.AddSeconds(-1),
                        }
                    ),
                ],
            _ => { },
            CancellationToken.None
        );

        using var response = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);

        var body = await response.Content.ReadAsStringAsync(CancellationToken.None);
        var key = Assert.Single(JsonWebKeySet.Parse(body).Keys);
        Assert.Equal("current", key.KeyId);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenIfNoneMatchHoldsTheEntityTag_AnswersNotModified()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            CreateOneKey,
            _ => { },
            CancellationToken.None
        );

        using var first = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);
        var tag = first.Headers.ETag?.ToString();
        Assert.NotNull(tag);

        using var second = await host.SendAsync(HttpMethod.Get, tag, CancellationToken.None);

        Assert.Equal(HttpStatusCode.NotModified, second.StatusCode);
        Assert.Equal(tag, second.Headers.ETag?.ToString());
        Assert.Equal("max-age=3600", second.Headers.CacheControl?.ToString());
        var body = await second.Content.ReadAsByteArrayAsync(CancellationToken.None);
        Assert.Empty(body);
    }

    [Fact]
    public async Task MapJsonWebKeySet_WhenAKeyExpiresBetweenRequests_ChangesTheEntityTag()
    {
        await using var host = await JsonWebKeySetTestHost.StartAsync(
            services =>
                [
                    JsonWebKeySetTestHost.CreateEccKey(
                        services,
                        new KeyMetadata { KeyId = "current" }
                    ),
                    JsonWebKeySetTestHost.CreateEccKey(
                        services,
                        new KeyMetadata
                        {
                            KeyId = "expiring",
                            ExpiresWhen = JsonWebKeySetTestHost.StartTime.AddHours(1),
                        }
                    ),
                ],
            _ => { },
            CancellationToken.None
        );

        using var first = await host.SendAsync(HttpMethod.Get, null, CancellationToken.None);
        var tag = first.Headers.ETag?.ToString();
        Assert.NotNull(tag);
        host.Time.Advance(TimeSpan.FromHours(2));

        using var second = await host.SendAsync(HttpMethod.Get, tag, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.NotEqual(tag, second.Headers.ETag?.ToString());
        var body = await second.Content.ReadAsStringAsync(CancellationToken.None);
        var key = Assert.Single(JsonWebKeySet.Parse(body).Keys);
        Assert.Equal("current", key.KeyId);
    }

    #endregion
}
