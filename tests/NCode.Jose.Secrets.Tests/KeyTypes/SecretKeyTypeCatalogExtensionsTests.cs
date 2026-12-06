// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

// See ADR-1584 and ADR-1585.
public class SecretKeyTypeCatalogExtensionsTests : BaseTests
{
    private DefaultSecretKeyTypeCatalog CreateCatalog()
    {
        var factory = CreateStrictMock<ISecretKeyFactory>();
        var ecc = new EccSecretKeyTypeDescriptor(factory.Object, new DefaultEccCurveCatalog([]));
        var xkp = CreateStrictMock<ISecretKeyTypeDescriptor>();
        xkp.Setup(x => x.KeyType).Returns("xkp").Verifiable();
        xkp.Setup(x => x.JwkKeyType)
            .Returns(new JsonWebKeyTypeDescriptor("XKP", ["pub"], ["sk"]))
            .Verifiable();
        return new DefaultSecretKeyTypeCatalog([ecc, xkp.Object]);
    }

    private Mock<ISecretKeyTypeCatalog> CreateUnboundCatalog()
    {
        var xkp = CreateStrictMock<ISecretKeyTypeDescriptor>();
        xkp.Setup(x => x.JwkKeyType)
            .Returns(new JsonWebKeyTypeDescriptor("XKP", ["pub"], ["sk"]))
            .Verifiable();
        var unbound = CreateStrictMock<ISecretKeyTypeDescriptor>();
        unbound.Setup(x => x.JwkKeyType).Returns((JsonWebKeyTypeDescriptor?)null).Verifiable();
        var unboundDescriptor = unbound.Object;
        ISecretKeyTypeDescriptor[] descriptors = [unboundDescriptor, xkp.Object];
        var catalog = CreateStrictMock<ISecretKeyTypeCatalog>();
        catalog
            .Setup(x => x.TryGetByJwkKeyType("XKP", out unboundDescriptor))
            .Returns(true)
            .Verifiable();
        catalog.Setup(x => x.Descriptors).Returns(descriptors).Verifiable();
        return catalog;
    }

    #region ContainsPrivateKeyMaterial Tests

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenRegisteredTypesOwnPrivateMember_ReturnsTrue()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQID","sk":"BAUG"}""");

        var result = catalog.ContainsPrivateKeyMaterial(element);

        Assert.True(result);
    }

    [Theory]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ","d":"AQ"}""")]
    [InlineData("""{"kty":"XKP","pub":"AQID","k":"BAUG"}""")]
    public void ContainsPrivateKeyMaterial_WhenStandardPrivateMember_ReturnsTrue(string json)
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.ContainsPrivateKeyMaterial(element);

        Assert.True(result);
    }

    [Theory]
    [InlineData("""{"kty":"XKP","pub":"AQID"}""")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}""")]
    public void ContainsPrivateKeyMaterial_WhenOnlyPublicMembers_ReturnsFalse(string json)
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.ContainsPrivateKeyMaterial(element);

        Assert.False(result);
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenAnotherRegisteredTypesPrivateMember_ReturnsFalse()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(
            """{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ","sk":"AQ"}"""
        );

        var result = catalog.ContainsPrivateKeyMaterial(element);

        Assert.False(result);
    }

    [Theory]
    [InlineData("""{"sk":"AQ"}""", true)]
    [InlineData("""{"d":"AQ"}""", true)]
    [InlineData("""{"k":"AQ"}""", true)]
    [InlineData("""{"kty":"","sk":"AQ"}""", true)]
    [InlineData("""{"kty":7,"sk":"AQ"}""", true)]
    [InlineData("""{"pub":"AQ"}""", false)]
    public void ContainsPrivateKeyMaterial_WhenKeyTypeIsMissingOrNotANonEmptyString_FailsClosed(
        string json,
        bool expected
    )
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.ContainsPrivateKeyMaterial(element);

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("""{"kty":"ZZZ","sk":"AQ"}""", true)]
    [InlineData("""{"kty":"ZZZ","d":"AQ"}""", true)]
    [InlineData("""{"kty":"ZZZ","priv":"AQ"}""", true)]
    [InlineData("""{"kty":"OKP","crv":"Ed25519","x":"AQ","d":"AQ"}""", true)]
    [InlineData("""{"kty":"ZZZ","pub":"AQ"}""", false)]
    public void ContainsPrivateKeyMaterial_WhenKeyTypeIsUnregistered_FailsClosed(
        string json,
        bool expected
    )
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.ContainsPrivateKeyMaterial(element);

        Assert.Equal(expected, result);
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenElementIsNotAnObject_ThrowsArgumentException()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("[]");

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.ContainsPrivateKeyMaterial(element)
        );

        Assert.Equal("element", exception.ParamName);
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenCatalogIsNull_ThrowsArgumentNullException()
    {
        ISecretKeyTypeCatalog catalog = null!;
        var element = JsonElement.Parse("{}");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.ContainsPrivateKeyMaterial(element)
        );

        Assert.Equal("catalog", exception.ParamName);
    }

    [Theory]
    [InlineData("""{"kty":"XKP","sk":"AQ"}""", true)]
    [InlineData("""{"kty":"XKP","pub":"AQ"}""", false)]
    public void ContainsPrivateKeyMaterial_WhenResolvedDescriptorHasNoJwkKeyType_FailsClosed(
        string json,
        bool expected
    )
    {
        var catalog = CreateUnboundCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.Object.ContainsPrivateKeyMaterial(element);

        Assert.Equal(expected, result);
    }

    #endregion

    #region TryCreateJsonWebKey Tests

    [Fact]
    public void TryCreateJsonWebKey_WhenKeyTypeIsRegistered_BuildsKeyUnderItsRules()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQID"}""");
        var found = catalog.TryGetByJwkKeyType("XKP", out var expected);
        Assert.True(found);
        Assert.NotNull(expected);

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var descriptor);

        Assert.True(result);
        Assert.Same(expected, descriptor);
        Assert.NotNull(key);
        Assert.Equal("XKP", key.KeyType);
        Assert.Same(expected.JwkKeyType, key.KeyTypeDescriptor);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenRegisteredTypesOwnPrivateMember_ThrowsArgumentException()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQID","sk":"BAUG"}""");

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.TryCreateJsonWebKey(element, out _, out _)
        );

        Assert.Equal("element", exception.ParamName);
        Assert.Contains("'sk'", exception.Message);
        Assert.DoesNotContain("BAUG", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenAnotherRegisteredTypesPrivateMember_BuildsKey()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(
            """{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ","sk":"AQ"}"""
        );

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var descriptor);

        Assert.True(result);
        Assert.NotNull(descriptor);
        Assert.NotNull(key);
        Assert.Equal("EC", key.KeyType);
    }

    [Theory]
    [InlineData("""{"pub":"AQ"}""")]
    [InlineData("""{"kty":"","pub":"AQ"}""")]
    [InlineData("""{"kty":7,"pub":"AQ"}""")]
    [InlineData("""{"kty":null,"pub":"AQ"}""")]
    [InlineData("""{"sk":"AQ"}""")]
    public void TryCreateJsonWebKey_WhenKeyTypeIsMissingOrNotANonEmptyString_ReturnsFalse(
        string json
    )
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var descriptor);

        Assert.False(result);
        Assert.Null(key);
        Assert.Null(descriptor);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenKeyTypeIsUnregistered_BuildsKeyWithoutDescriptor()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"ZZZ","pub":"AQ"}""");

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var descriptor);

        Assert.True(result);
        Assert.Null(descriptor);
        Assert.NotNull(key);
        Assert.Equal("ZZZ", key.KeyType);
        Assert.Null(key.KeyTypeDescriptor);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenKeyTypeIsUnregisteredButStandard_BuildsKeyUnderStandardRules()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"OKP","crv":"Ed25519","x":"AQ"}""");

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var descriptor);

        Assert.True(result);
        Assert.Null(descriptor);
        Assert.NotNull(key);
        Assert.Same(JsonWebKeyTypeDescriptors.Okp, key.KeyTypeDescriptor);
    }

    [Theory]
    [InlineData("""{"kty":"ZZZ","sk":"AQ"}""")]
    [InlineData("""{"kty":"ZZZ","d":"AQ"}""")]
    public void TryCreateJsonWebKey_WhenUnregisteredKeyTypeCarriesPrivateMember_ThrowsArgumentException(
        string json
    )
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse(json);

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.TryCreateJsonWebKey(element, out _, out _)
        );

        Assert.Equal("element", exception.ParamName);
        Assert.StartsWith("The JWK's key type has no registered rules", exception.Message);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenResolvedDescriptorHasNoJwkKeyType_BuildsKeyWithoutDescriptor()
    {
        var catalog = CreateUnboundCatalog();
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQ"}""");

        var result = catalog.Object.TryCreateJsonWebKey(element, out var key, out var descriptor);

        Assert.True(result);
        Assert.Null(descriptor);
        Assert.NotNull(key);
        Assert.Null(key.KeyTypeDescriptor);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenResolvedDescriptorHasNoJwkKeyType_FailsClosed()
    {
        var catalog = CreateUnboundCatalog();
        var element = JsonElement.Parse("""{"kty":"XKP","sk":"AQ"}""");

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.Object.TryCreateJsonWebKey(element, out _, out _)
        );

        Assert.Equal("element", exception.ParamName);
        Assert.StartsWith("The JWK's key type has no registered rules", exception.Message);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenElementIsNotAnObject_ThrowsArgumentException()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("[]");

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.TryCreateJsonWebKey(element, out _, out _)
        );

        Assert.Equal("element", exception.ParamName);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenCatalogIsNull_ThrowsArgumentNullException()
    {
        ISecretKeyTypeCatalog catalog = null!;
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQ"}""");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.TryCreateJsonWebKey(element, out _, out _)
        );

        Assert.Equal("catalog", exception.ParamName);
    }

    #endregion
}
