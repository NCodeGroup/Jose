// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt.AspNetCore.Endpoints;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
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

    private static SecretKey CreateEccKey(IServiceProvider services, KeyMetadata metadata)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return services.GetRequiredService<ISecretKeyFactory>().CreateEcc(metadata, ecdsa);
    }

    private static SecretKey CreateSymmetricKey(IServiceProvider services, string keyId)
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        return services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(metadata, RandomNumberGenerator.GetBytes(32));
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

    #region CacheControl Property Tests

    [Fact]
    public void CacheControl_WhenTheMaxAgeIsOneHour_IsMaxAge3600()
    {
        using var services = CreateServices();
        var endpoint = CreateEndpoint(services, [], TimeSpan.FromHours(1));

        var cacheControl = endpoint.CacheControl;

        Assert.Equal("max-age=3600", cacheControl);
    }

    [Fact]
    public void CacheControl_WhenTheMaxAgeHasAFraction_SendsItsWholeSeconds()
    {
        using var services = CreateServices();
        var endpoint = CreateEndpoint(services, [], TimeSpan.FromMilliseconds(90_900));

        var cacheControl = endpoint.CacheControl;

        Assert.Equal("max-age=90", cacheControl);
    }

    #endregion

    #region ComputeEntityTag Tests

    [Fact]
    public void ComputeEntityTag_WhenGivenABody_QuotesTheBase64UrlOfItsSha256()
    {
        var body = SecureEncoding.UTF8.GetBytes("""{"keys":[]}""");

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
        var first = SecureEncoding.UTF8.GetBytes("""{"keys":[]}""");
        var second = SecureEncoding.UTF8.GetBytes("""{"keys":[{}]}""");

        var firstTag = JsonWebKeySetEndpoint.ComputeEntityTag(first);
        var secondTag = JsonWebKeySetEndpoint.ComputeEntityTag(second);

        Assert.NotEqual(firstTag, secondTag);
    }

    #endregion

    #region CreateKeySet Tests

    [Fact]
    public void CreateKeySet_WhenTheKeysAreAsymmetric_ListsTheirPublicHalves()
    {
        using var services = CreateServices();
        var first = CreateEccKey(services, new KeyMetadata { KeyId = "ec-1" });
        var second = CreateEccKey(services, new KeyMetadata { KeyId = "ec-2" });
        var endpoint = CreateEndpoint(services, [first, second], TimeSpan.FromHours(1));

        var keySet = endpoint.CreateKeySet();

        Assert.Equal(["ec-1", "ec-2"], GetKeyIds(endpoint).Order());
        foreach (var key in keySet.Keys)
        {
            Assert.DoesNotContain("\"d\"", key.ToJsonString());
        }
    }

    [Fact]
    public void CreateKeySet_WhenAKeyIsSymmetric_LeavesItOut()
    {
        using var services = CreateServices();
        var ecKey = CreateEccKey(services, new KeyMetadata { KeyId = "ec-1" });
        var octKey = CreateSymmetricKey(services, "oct-1");
        var endpoint = CreateEndpoint(services, [ecKey, octKey], TimeSpan.FromHours(1));

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-1"], keyIds);
    }

    [Fact]
    public void CreateKeySet_WhenAKeyHasExpired_LeavesItOut()
    {
        using var services = CreateServices();
        var current = CreateEccKey(services, new KeyMetadata { KeyId = "ec-1" });
        var expired = CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-2", ExpiresWhen = Now.AddSeconds(-1) }
        );
        var endpoint = CreateEndpoint(services, [current, expired], TimeSpan.FromHours(1));

        var keyIds = GetKeyIds(endpoint);

        Assert.Equal(["ec-1"], keyIds);
    }

    [Fact]
    public void CreateKeySet_WhenAKeyIsUpcomingOrRetired_ListsIt()
    {
        using var services = CreateServices();
        var upcoming = CreateEccKey(
            services,
            new KeyMetadata { KeyId = "ec-1", ActivatesWhen = Now.AddDays(1) }
        );
        var retired = CreateEccKey(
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

        Assert.Equal(["ec-1", "ec-2"], keyIds.Order());
    }

    [Fact]
    public void CreateKeySet_WhenThereAreNoKeys_IsEmpty()
    {
        using var services = CreateServices();
        var endpoint = CreateEndpoint(services, [], TimeSpan.FromHours(1));

        var json = endpoint.CreateKeySet().ToJsonString();

        Assert.Equal("""{"keys":[]}""", json);
    }

    #endregion
}
