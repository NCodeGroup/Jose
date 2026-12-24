// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.JsonWebKeys;

// See ADR-1584, ADR-1585, ADR-1592 and ADR-1715.
public class JsonWebKeyProjectionCatalogExtensionsTests : BaseTests
{
    private DefaultJsonWebKeyProjectionCatalog CreateCatalog()
    {
        var xkp = CreateStrictMock<IJsonWebKeyProjection>();
        xkp.Setup(x => x.KeyType).Returns("xkp").Verifiable();
        xkp.Setup(x => x.JwkKeyType)
            .Returns(new JsonWebKeyTypeDescriptor("XKP", ["pub"], ["sk"]))
            .Verifiable();
        return new DefaultJsonWebKeyProjectionCatalog([
            new EccJsonWebKeyProjection(EccCurveCatalog),
            xkp.Object,
        ]);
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

    [Theory]
    [InlineData("""{"kty":"RSA","n":"AQ","e":"AQAB","oth":[]}""", false)]
    [InlineData("""{"kty":"ZZZ","pub":"AQ","oth":[]}""", false)]
    [InlineData("""{"pub":"AQ","oth":[]}""", false)]
    [InlineData("""{"kty":"RSA","n":"AQ","e":"AQAB","oth":[{"r":"AQ"}]}""", true)]
    [InlineData("""{"kty":"ZZZ","pub":"AQ","oth":[{"r":"AQ"}]}""", true)]
    [InlineData("""{"kty":"ZZZ","pub":"AQ","oth":null}""", true)]
    public void ContainsPrivateKeyMaterial_WhenOthIsPresent_PassesOnlyAnEmptyArray(
        string json,
        bool expected
    )
    {
        var catalog = new DefaultJsonWebKeyProjectionCatalog([new RsaJsonWebKeyProjection()]);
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
        IJsonWebKeyProjectionCatalog catalog = null!;
        var element = JsonElement.Parse("{}");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.ContainsPrivateKeyMaterial(element)
        );

        Assert.Equal("catalog", exception.ParamName);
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

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var projection);

        Assert.True(result);
        Assert.Same(expected, projection);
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

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var projection);

        Assert.True(result);
        Assert.NotNull(projection);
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

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var projection);

        Assert.False(result);
        Assert.Null(key);
        Assert.Null(projection);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenKeyTypeIsUnregistered_BuildsKeyWithoutProjection()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"ZZZ","pub":"AQ"}""");

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var projection);

        Assert.True(result);
        Assert.Null(projection);
        Assert.NotNull(key);
        Assert.Equal("ZZZ", key.KeyType);
        Assert.Null(key.KeyTypeDescriptor);
    }

    [Fact]
    public void TryCreateJsonWebKey_WhenKeyTypeIsUnregisteredButStandard_BuildsKeyUnderStandardRules()
    {
        var catalog = CreateCatalog();
        var element = JsonElement.Parse("""{"kty":"OKP","crv":"Ed25519","x":"AQ"}""");

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var projection);

        Assert.True(result);
        Assert.Null(projection);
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
    public void TryCreateJsonWebKey_WhenUnregisteredKeyTypeCarriesAnEmptyOth_BuildsKey()
    {
        var catalog = new DefaultJsonWebKeyProjectionCatalog([new RsaJsonWebKeyProjection()]);
        var element = JsonElement.Parse("""{"kty":"ZZZ","pub":"AQ","oth":[]}""");

        var result = catalog.TryCreateJsonWebKey(element, out var key, out var projection);

        Assert.True(result);
        Assert.Null(projection);
        Assert.NotNull(key);
        Assert.Equal("ZZZ", key.KeyType);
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
        IJsonWebKeyProjectionCatalog catalog = null!;
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQ"}""");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.TryCreateJsonWebKey(element, out _, out _)
        );

        Assert.Equal("catalog", exception.ParamName);
    }

    #endregion

    #region TryExportPublicKey Tests

    private static DefaultJsonWebKeyProjectionCatalog CreateStandardCatalog() =>
        new([
            new RsaJsonWebKeyProjection(),
            new EccJsonWebKeyProjection(EccCurveCatalog),
            new SymmetricJsonWebKeyProjection(),
        ]);

    private static SecretKey CreateEccKey(string keyId)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return SecretKeyFactory.CreateEcc(
            new KeyMetadata
            {
                KeyId = keyId,
                Use = "sig",
                Algorithm = "ES256",
            },
            ecdsa
        );
    }

    [Fact]
    public void TryExportPublicKey_WhenAsymmetricKey_ReturnsPublicJwk()
    {
        var catalog = CreateStandardCatalog();
        var secretKey = CreateEccKey("k1");

        var result = catalog.TryExportPublicKey(secretKey, out var publicKey);

        Assert.True(result);
        Assert.NotNull(publicKey);
        Assert.Equal("EC", publicKey.KeyType);
        Assert.Equal("k1", publicKey.KeyId);
        Assert.False(publicKey.AsElement().TryGetProperty("d", out _));
    }

    [Fact]
    public void TryExportPublicKey_WhenSymmetricKey_ReturnsFalse()
    {
        var catalog = CreateStandardCatalog();
        var secretKey = SecretKeyFactory.CreateSymmetric(new KeyMetadata(), new byte[32]);

        var result = catalog.TryExportPublicKey(secretKey, out var publicKey);

        Assert.False(result);
        Assert.Null(publicKey);
    }

    [Fact]
    public void TryExportPublicKey_WhenKeyTypeHasNoProjection_ReturnsFalse()
    {
        var catalog = new DefaultJsonWebKeyProjectionCatalog([new RsaJsonWebKeyProjection()]);
        var secretKey = CreateEccKey("k1");

        var result = catalog.TryExportPublicKey(secretKey, out var publicKey);

        Assert.False(result);
        Assert.Null(publicKey);
    }

    [Fact]
    public void TryExportPublicKey_WhenCatalogIsNull_ThrowsArgumentNullException()
    {
        IJsonWebKeyProjectionCatalog catalog = null!;
        var secretKey = CreateEccKey("k1");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.TryExportPublicKey(secretKey, out _)
        );

        Assert.Equal("catalog", exception.ParamName);
    }

    #endregion

    #region ExportPublicKeySet Tests

    [Fact]
    public void ExportPublicKeySet_WhenMixedKeys_ExportsPublicKeysInOrder()
    {
        var catalog = CreateStandardCatalog();
        var first = CreateEccKey("k1");
        var symmetric = SecretKeyFactory.CreateSymmetric(new KeyMetadata(), new byte[32]);
        var second = CreateEccKey("k2");

        var keySet = catalog.ExportPublicKeySet([first, symmetric, second]);

        Assert.Equal(["k1", "k2"], keySet.Keys.Select(key => key.KeyId));
    }

    [Fact]
    public void ExportPublicKeySet_WhenPredicateRefusesKey_LeavesItOut()
    {
        var catalog = CreateStandardCatalog();
        var first = CreateEccKey("k1");
        var second = CreateEccKey("k2");

        var keySet = catalog.ExportPublicKeySet([first, second], key => key.Metadata.KeyId != "k1");

        Assert.Equal(["k2"], keySet.Keys.Select(key => key.KeyId));
    }

    [Fact]
    public void ExportPublicKeySet_WhenNoKeys_ReturnsEmptySet()
    {
        var catalog = CreateStandardCatalog();

        var keySet = catalog.ExportPublicKeySet([]);

        Assert.Empty(keySet.Keys);
    }

    #endregion
}
