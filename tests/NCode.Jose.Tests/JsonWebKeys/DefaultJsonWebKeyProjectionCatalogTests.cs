// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets.KeyTypes;
using NCode.Jwk;

namespace NCode.Jose.Tests.JsonWebKeys;

// See ADR-1592.
public class DefaultJsonWebKeyProjectionCatalogTests : BaseTests
{
    private Mock<IJsonWebKeyProjection> CreateProjection(string keyType, string jwkKeyType)
    {
        var mockProjection = CreateStrictMock<IJsonWebKeyProjection>();
        mockProjection.Setup(x => x.KeyType).Returns(keyType).Verifiable();
        mockProjection
            .Setup(x => x.JwkKeyType)
            .Returns(new JsonWebKeyTypeDescriptor(jwkKeyType, [], []))
            .Verifiable();
        return mockProjection;
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTwoKeyTypesShareJwkKeyType_Throws()
    {
        var rsa = new RsaJsonWebKeyProjection();
        var custom = CreateProjection("custom", "RSA");

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new DefaultJsonWebKeyProjectionCatalog([rsa, custom.Object])
        );

        Assert.Contains("'RSA'", exception.Message, StringComparison.Ordinal);
    }

    #endregion

    #region TryGet Tests

    [Fact]
    public void TryGet_WhenRegistered_ReturnsProjection()
    {
        var rsa = new RsaJsonWebKeyProjection();
        var ecc = new EccJsonWebKeyProjection(new DefaultEccCurveCatalog([]));
        var symmetric = new SymmetricJsonWebKeyProjection();
        var catalog = new DefaultJsonWebKeyProjectionCatalog([rsa, ecc, symmetric]);

        var found = catalog.TryGet("ecc", out var projection);

        Assert.True(found);
        Assert.Same(ecc, projection);
        Assert.Equal(3, catalog.Projections.Count);
    }

    #endregion

    #region TryGetByJwkKeyType Tests

    [Fact]
    public void TryGetByJwkKeyType_WhenContributedKeyType_ReturnsProjection()
    {
        var rsa = new RsaJsonWebKeyProjection();
        var contributed = CreateProjection("xkp", "XKP");
        var catalog = new DefaultJsonWebKeyProjectionCatalog([rsa, contributed.Object]);

        var found = catalog.TryGetByJwkKeyType("XKP", out var projection);

        Assert.True(found);
        Assert.Same(contributed.Object, projection);
    }

    [Fact]
    public void TryGetByJwkKeyType_WhenUnknown_ReturnsFalse()
    {
        var catalog = new DefaultJsonWebKeyProjectionCatalog([new RsaJsonWebKeyProjection()]);

        var found = catalog.TryGetByJwkKeyType("OKP", out var projection);

        Assert.False(found);
        Assert.Null(projection);
    }

    [Fact]
    public void TryGetByJwkKeyType_WhenCaseDiffers_ReturnsFalse()
    {
        var catalog = new DefaultJsonWebKeyProjectionCatalog([new RsaJsonWebKeyProjection()]);

        var found = catalog.TryGetByJwkKeyType("rsa", out _);

        Assert.False(found);
    }

    [Fact]
    public void TryGetByJwkKeyType_WhenKeyTypeIsOverridden_ReturnsLastRegistered()
    {
        var original = new RsaJsonWebKeyProjection();
        var replacement = new RsaJsonWebKeyProjection();
        var catalog = new DefaultJsonWebKeyProjectionCatalog([original, replacement]);

        var foundByJwkKeyType = catalog.TryGetByJwkKeyType("RSA", out var byJwkKeyType);
        var foundByKeyType = catalog.TryGet("rsa", out var byKeyType);

        Assert.True(foundByJwkKeyType);
        Assert.Same(replacement, byJwkKeyType);
        Assert.True(foundByKeyType);
        Assert.Same(replacement, byKeyType);
    }

    #endregion
}
