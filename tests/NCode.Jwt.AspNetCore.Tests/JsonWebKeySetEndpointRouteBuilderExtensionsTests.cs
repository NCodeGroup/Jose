// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Routing;
using NCode.Jose;
using NCode.Secrets;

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
    [InlineData(0L)]
    [InlineData(TimeSpan.TicksPerDay)]
    public async Task MapJsonWebKeySet_WhenTheCacheMaxAgeIsWithinItsBounds_MapsTheEndpoint(
        long ticks
    )
    {
        await using var app = BuildApp();

        app.MapJsonWebKeySet(Pattern, options => options.CacheMaxAge = TimeSpan.FromTicks(ticks));

        Assert.NotNull(FindEndpoint(app));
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

    #endregion
}
