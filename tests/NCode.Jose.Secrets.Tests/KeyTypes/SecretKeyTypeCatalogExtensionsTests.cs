// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

// See ADR-1584.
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
        catalog.Setup(x => x.Descriptors).Returns(descriptors);
        var element = JsonElement.Parse(json);

        var result = catalog.Object.ContainsPrivateKeyMaterial(element);

        Assert.Equal(expected, result);
    }

    #endregion
}
