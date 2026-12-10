// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.KeyTypes;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Tests.ContributedKeyTypes;
using NCode.Jwt.SdJwt.Verification;

namespace NCode.Jwt.SdJwt.Tests.Verification;

public sealed class JwkConfirmationKeyResolverTests : IAsyncLifetime
{
    private SdJwtTestHost Host { get; } = new();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await Host.DisposeAsync();

    private JwkConfirmationKeyResolver CreateResolver() =>
        new(
            Host.ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>(),
            Host.ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>()
        );

    // An XKP 'jwk' whose 'pub' is a real P-256 SubjectPublicKeyInfo, so the public half alone resolves and only the
    // private member 'sk', when present, makes the difference.
    private static JsonElement CreateXkpConfirmation(bool includePrivateMember)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        var publicMember = BinaryTextEncoding.EncodeToString(
            subjectPublicKeyInfo,
            BinaryTextFormat.Base64UrlStrict
        );
        var jwk = new JsonObject
        {
            [JsonWebKeyParameterNames.KeyType] = XkpKeyType.JwkKeyType.Name,
            [XkpKeyType.PublicMember] = publicMember,
        };
        if (includePrivateMember)
            jwk[XkpKeyType.PrivateMember] = "AA";

        var confirmation = new JsonObject { ["jwk"] = jwk };
        return confirmation.Deserialize<JsonElement>();
    }

    #region ResolveAsync Tests

    [Fact]
    public async Task ResolveAsync_WithPublicEcJwk_ReturnsThePublicKey()
    {
        var confirmation = JsonElement.Parse($$$"""{"jwk":{{{Host.HolderJwk.ToJsonString()}}}}""");

        var key = await CreateResolver().ResolveAsync(confirmation, CancellationToken.None);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.Equal(SdJwtTestHost.HolderKeyId, eccKey.KeyId);
        Assert.Equal(256, eccKey.KeySizeBits);
    }

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{"jwk":"x"}""")]
    [InlineData("""{"jwk":{}}""")]
    [InlineData("""{"jwk":{"kty":"XKP","sk":"AA"}}""")]
    [InlineData("""{"jwk":{"kty":"oct","k":"AAAA"}}""")]
    [InlineData("""{"jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}}""")]
    public async Task ResolveAsync_WithUnusableJwk_ReturnsNull(string confirmationJson)
    {
        var confirmation = JsonElement.Parse(confirmationJson);

        var key = await CreateResolver().ResolveAsync(confirmation, CancellationToken.None);

        Assert.Null(key);
    }

    [Fact]
    public async Task ResolveAsync_WithAJwkThatCarriesItsPrivateHalf_ReturnsNull()
    {
        // The public half alone resolves, so only the private member makes the difference.
        var jwk = JsonObject.Create(Host.HolderJwk.AsElement());
        Assert.NotNull(jwk);
        jwk["d"] = "AA";
        var confirmation = JsonElement.Parse($$$"""{"jwk":{{{jwk.ToJsonString()}}}}""");

        var key = await CreateResolver().ResolveAsync(confirmation, CancellationToken.None);

        Assert.Null(key);
    }

    [Fact]
    public async Task ResolveAsync_WithAPublicContributedJwk_ReturnsItsKey()
    {
        await using var host = new SdJwtTestHost(configureServices: SdJwtTestHost.AddXkpKeyType);
        var catalog = host.ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var projectionCatalog =
            host.ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var resolver = new JwkConfirmationKeyResolver(catalog, projectionCatalog);
        var confirmation = CreateXkpConfirmation(includePrivateMember: false);

        var key = await resolver.ResolveAsync(confirmation, CancellationToken.None);

        Assert.IsType<XkpSecretKey>(key);
    }

    [Fact]
    public async Task ResolveAsync_WithAContributedJwkThatCarriesItsPrivateMember_ReturnsNull()
    {
        await using var host = new SdJwtTestHost(configureServices: SdJwtTestHost.AddXkpKeyType);
        var catalog = host.ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var projectionCatalog =
            host.ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var resolver = new JwkConfirmationKeyResolver(catalog, projectionCatalog);
        var confirmation = CreateXkpConfirmation(includePrivateMember: true);

        var key = await resolver.ResolveAsync(confirmation, CancellationToken.None);

        Assert.Null(key);
    }

    [Fact]
    public void Member_IsJwk()
    {
        Assert.Equal("jwk", CreateResolver().Member);
    }

    #endregion
}
