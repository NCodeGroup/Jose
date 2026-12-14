// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt.AspNetCore.Endpoints;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Tests.Endpoints;

public class JsonWebKeySetEndpointTests
{
    private static DateTimeOffset Now { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    private static JsonWebKeySetEndpoint CreateEndpoint(
        IServiceProvider services,
        IEnumerable<SecretKey> keys,
        TimeSpan cacheMaxAge
    )
    {
        var catalog = services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var factory = services.GetRequiredService<ISecretKeyCollectionProviderFactory>();
        var provider = factory.CreateStatic(keys);
        return new JsonWebKeySetEndpoint(catalog, provider, new FakeTimeProvider(Now), cacheMaxAge);
    }

    private static string[] GetKeyIds(JsonWebKeySetEndpoint endpoint) =>
        [.. endpoint.CreateKeySet().Keys.Select(key => key.KeyId ?? string.Empty)];

    private static string GetEntityTag(JsonWebKeySetEndpoint endpoint) =>
        JsonWebKeySetEndpoint.ComputeEntityTag(
            SecureEncoding.UTF8.GetBytes(endpoint.CreateKeySet().ToJsonString())
        );

    private static async ValueTask<(
        HttpContext Context,
        string EntityTag,
        string Json
    )> InvokeAsync(string method, string? ifNoneMatch, CancellationToken cancellationToken)
    {
        await using var services = CreateServices();
        var key = JsonWebKeySetTestHost.CreateEccKey(services, new KeyMetadata { KeyId = "ec-1" });
        var endpoint = CreateEndpoint(services, [key], TimeSpan.FromHours(1));
        var entityTag = GetEntityTag(endpoint);
        var json = endpoint.CreateKeySet().ToJsonString();

        var context = new DefaultHttpContext { RequestAborted = cancellationToken };
        context.Request.Method = method;
        if (ifNoneMatch is not null)
        {
            context.Request.Headers.IfNoneMatch = ifNoneMatch.Replace("{tag}", entityTag);
        }

        context.Response.Body = new MemoryStream();

        await endpoint.InvokeAsync(context);

        return (context, entityTag, json);
    }

    private static string ReadBody(HttpContext context)
    {
        var stream = (MemoryStream)context.Response.Body;
        return SecureEncoding.UTF8.GetString(stream.ToArray());
    }

    #region CacheControl Property Tests

    [Fact]
    public async Task CacheControl_WhenTheMaxAgeIsOneHour_IsMaxAge3600()
    {
        await using var services = CreateServices();
        var endpoint = CreateEndpoint(services, [], TimeSpan.FromHours(1));

        var cacheControl = endpoint.CacheControl;

        Assert.Equal("max-age=3600", cacheControl);
    }

    [Fact]
    public async Task CacheControl_WhenTheMaxAgeHasAFraction_SendsItsWholeSeconds()
    {
        await using var services = CreateServices();
        var endpoint = CreateEndpoint(services, [], TimeSpan.FromMilliseconds(90_900));

        var cacheControl = endpoint.CacheControl;

        Assert.Equal("max-age=90", cacheControl);
    }

    #endregion

    #region ComputeEntityTag Tests

    [Fact]
    public void ComputeEntityTag_WhenGivenABody_QuotesTheBase64UrlOfItsSha256()
    {
        var body = """{"keys":[]}"""u8;

        var entityTag = JsonWebKeySetEndpoint.ComputeEntityTag(body);

        var expected =
            "\""
            + BinaryTextEncoding.EncodeToString(
                SHA256.HashData(body),
                BinaryTextFormat.Base64UrlStrict
            )
            + "\"";
        Assert.Equal(expected, entityTag);
    }

    [Fact]
    public void ComputeEntityTag_WhenTheBodiesDiffer_Differs()
    {
        var first = """{"keys":[]}"""u8;
        var second = """{"keys":[{}]}"""u8;

        var firstTag = JsonWebKeySetEndpoint.ComputeEntityTag(first);
        var secondTag = JsonWebKeySetEndpoint.ComputeEntityTag(second);

        Assert.NotEqual(firstTag, secondTag);
    }

    #endregion

    #region CreateKeySet Tests

    [Fact]
    public async Task CreateKeySet_WhenTheKeysAreAsymmetric_ListsTheirPublicHalves()
    {
        await using var services = CreateServices();
        var first = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1" }
        );
        var second = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-2" }
        );
        var endpoint = CreateEndpoint(services, [first, second], TimeSpan.FromHours(1));

        var keySet = endpoint.CreateKeySet();

        Assert.Equal(["ec-1", "ec-2"], GetKeyIds(endpoint).Order());
        foreach (var key in keySet.Keys)
        {
            Assert.DoesNotContain("\"d\"", key.ToJsonString());
        }
    }

    [Fact]
    public async Task CreateKeySet_WhenAKeyIsSymmetric_LeavesItOut()
    {
        await using var services = CreateServices();
        var ecKey = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1" }
        );
        var octKey = JsonWebKeySetTestHost.CreateSymmetricKey(services, "oct-1");
        var endpoint = CreateEndpoint(services, [ecKey, octKey], TimeSpan.FromHours(1));

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-1"], keyIds);
    }

    [Fact]
    public async Task CreateKeySet_WhenTheCollectionIsOrdered_KeepsItsOrder()
    {
        await using var services = CreateServices();
        var first = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1", ExpiresWhen = Now.AddDays(1) }
        );
        var second = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-2", ExpiresWhen = Now.AddDays(2) }
        );
        var endpoint = CreateEndpoint(services, [first, second], TimeSpan.FromHours(1));

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-2", "ec-1"], keyIds);
    }

    [Fact]
    public async Task CreateKeySet_WhenAKeyTypeHasNoProjection_LeavesItOut()
    {
        await using var services = CreateServices();
        var ecKey = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1" }
        );
        var rsaKey = JsonWebKeySetTestHost.CreateRsaKey(services, "rsa-1");
        var catalog = new CatalogWithout(
            services.GetRequiredService<IJsonWebKeyProjectionCatalog>(),
            rsaKey.KeyType
        );
        var provider = services
            .GetRequiredService<ISecretKeyCollectionProviderFactory>()
            .CreateStatic([ecKey, rsaKey]);
        var endpoint = new JsonWebKeySetEndpoint(
            catalog,
            provider,
            new FakeTimeProvider(Now),
            TimeSpan.FromHours(1)
        );

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-1"], keyIds);
    }

    [Fact]
    public async Task CreateKeySet_WhenAKeyHasExpired_LeavesItOut()
    {
        await using var services = CreateServices();
        var current = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1" }
        );
        var expired = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-2", ExpiresWhen = Now.AddSeconds(-1) }
        );
        var endpoint = CreateEndpoint(services, [current, expired], TimeSpan.FromHours(1));

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-1"], keyIds);
    }

    [Fact]
    public async Task CreateKeySet_WhenAKeyIsUpcomingOrRetired_ListsIt()
    {
        await using var services = CreateServices();
        var upcoming = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1", ActivatesWhen = Now.AddDays(1) }
        );
        var retired = JsonWebKeySetTestHost.CreateEccKey(
            services,
            new KeyMetadata
            {
                KeyId = "ec-2",
                RetiresWhen = Now.AddDays(-1),
                ExpiresWhen = Now.AddDays(1),
            }
        );
        var endpoint = CreateEndpoint(services, [upcoming, retired], TimeSpan.FromHours(1));

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-1", "ec-2"], keyIds);
    }

    [Fact]
    public async Task CreateKeySet_WhenThereAreNoKeys_IsEmpty()
    {
        await using var services = CreateServices();
        var endpoint = CreateEndpoint(services, [], TimeSpan.FromHours(1));

        var json = endpoint.CreateKeySet().ToJsonString();

        Assert.Equal("""{"keys":[]}""", json);
    }

    #endregion

    #region InvokeAsync Tests

    [Fact]
    public async Task InvokeAsync_WhenGet_WritesTheSetAsItsMediaType()
    {
        var (context, _, json) = await InvokeAsync("GET", null, CancellationToken.None);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.Equal("application/jwk-set+json", context.Response.ContentType);
        Assert.Equal(json, ReadBody(context));
        Assert.Equal(SecureEncoding.UTF8.GetByteCount(json), context.Response.ContentLength);
    }

    [Fact]
    public async Task InvokeAsync_WhenGet_SendsTheCacheControlAndTheEntityTag()
    {
        var (context, entityTag, _) = await InvokeAsync("GET", null, CancellationToken.None);

        Assert.Equal("max-age=3600", context.Response.Headers.CacheControl.ToString());
        Assert.Equal(entityTag, context.Response.Headers.ETag.ToString());
    }

    [Fact]
    public async Task InvokeAsync_WhenHead_SendsTheHeadersWithoutTheBody()
    {
        var (context, entityTag, _) = await InvokeAsync("HEAD", null, CancellationToken.None);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.Equal("application/jwk-set+json", context.Response.ContentType);
        Assert.Equal(entityTag, context.Response.Headers.ETag.ToString());
        Assert.Equal(string.Empty, ReadBody(context));
    }

    [Theory]
    [InlineData("GET", "{tag}")]
    [InlineData("GET", "W/{tag}")]
    [InlineData("GET", "*")]
    [InlineData("GET", "\"other\", {tag}")]
    [InlineData("HEAD", "{tag}")]
    public async Task InvokeAsync_WhenIfNoneMatchMatches_AnswersNotModified(
        string method,
        string ifNoneMatch
    )
    {
        var (context, entityTag, _) = await InvokeAsync(
            method,
            ifNoneMatch,
            CancellationToken.None
        );

        Assert.Equal(StatusCodes.Status304NotModified, context.Response.StatusCode);
        Assert.Equal(entityTag, context.Response.Headers.ETag.ToString());
        Assert.Equal("max-age=3600", context.Response.Headers.CacheControl.ToString());
        Assert.Null(context.Response.ContentType);
        Assert.Equal(string.Empty, ReadBody(context));
    }

    [Fact]
    public async Task InvokeAsync_WhenIfNoneMatchHoldsAnotherTag_WritesTheSet()
    {
        var (context, _, json) = await InvokeAsync("GET", "\"other\"", CancellationToken.None);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.Equal(json, ReadBody(context));
    }

    [Fact]
    public async Task InvokeAsync_WhenIfNoneMatchDoesNotParse_WritesTheSet()
    {
        var (context, _, json) = await InvokeAsync("GET", "not a tag", CancellationToken.None);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.Equal(json, ReadBody(context));
    }

    #endregion

    /// <summary>
    /// A projection catalog that has no projection for one key type and otherwise answers as another catalog does.
    /// </summary>
    private sealed class CatalogWithout(IJsonWebKeyProjectionCatalog inner, string missingKeyType)
        : IJsonWebKeyProjectionCatalog
    {
        public IReadOnlyCollection<IJsonWebKeyProjection> Projections => inner.Projections;

        public bool TryGet(
            string keyType,
            [NotNullWhen(true)] out IJsonWebKeyProjection? projection
        )
        {
            if (keyType == missingKeyType)
            {
                projection = null;
                return false;
            }

            return inner.TryGet(keyType, out projection);
        }

        public bool TryGetByJwkKeyType(
            string jwkKeyType,
            [NotNullWhen(true)] out IJsonWebKeyProjection? projection
        ) => inner.TryGetByJwkKeyType(jwkKeyType, out projection);
    }
}
