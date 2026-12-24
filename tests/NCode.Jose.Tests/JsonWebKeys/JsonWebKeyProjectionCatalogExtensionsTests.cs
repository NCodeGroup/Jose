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

    #region ImportPublicKey Tests

    private static JsonElement ExportEccPublicJwk(string keyId)
    {
        var catalog = CreateStandardCatalog();
        var secretKey = CreateEccKey(keyId);
        Assert.True(catalog.TryExportPublicKey(secretKey, out var publicKey));
        return publicKey.AsElement();
    }

    [Fact]
    public void ImportPublicKey_WhenPublicEccJwk_ReturnsKeyWithJwkMetadata()
    {
        var catalog = CreateStandardCatalog();
        var element = ExportEccPublicJwk("k1");

        var result = catalog.ImportPublicKey(DefaultSecretKeyTypeCatalog, element);

        Assert.True(result.IsValid);
        Assert.Equal("k1", result.SecretKey.Metadata.KeyId);
        Assert.Equal("sig", result.SecretKey.Metadata.Use);
        Assert.Equal("ES256", result.SecretKey.Metadata.Algorithm);
        Assert.Equal("EC", result.JsonWebKey.KeyType);
        Assert.Null(result.FailureCode);
    }

    [Fact]
    public void ImportPublicKey_WhenMetadataGiven_UsesIt()
    {
        var catalog = CreateStandardCatalog();
        var element = ExportEccPublicJwk("k1");

        var result = catalog.ImportPublicKey(
            DefaultSecretKeyTypeCatalog,
            element,
            new KeyMetadata { KeyId = "other" }
        );

        Assert.True(result.IsValid);
        Assert.Equal("other", result.SecretKey.Metadata.KeyId);
        Assert.Null(result.SecretKey.Metadata.Use);
    }

    [Theory]
    [InlineData("""{"crv":"P-256"}""", JsonWebKeyImportFailureCodes.InvalidKeyType)]
    [InlineData("""{"kty":""}""", JsonWebKeyImportFailureCodes.InvalidKeyType)]
    [InlineData("""{"kty":7}""", JsonWebKeyImportFailureCodes.InvalidKeyType)]
    [InlineData("""{"kty":"XYZ"}""", JsonWebKeyImportFailureCodes.UnsupportedKeyType)]
    [InlineData("""{"kty":"oct","k":"AQID"}""", JsonWebKeyImportFailureCodes.SymmetricKeyType)]
    [InlineData(
        """{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ","d":"AQ"}""",
        JsonWebKeyImportFailureCodes.PrivateKeyMaterial
    )]
    [InlineData(
        """{"kty":"EC","crv":"P-256","x":"\uD800","y":"AQ"}""",
        JsonWebKeyImportFailureCodes.InvalidJsonWebKey
    )]
    [InlineData(
        """{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}""",
        JsonWebKeyImportFailureCodes.InvalidPublicKey
    )]
    public void ImportPublicKey_WhenCheckFails_ReturnsFailureCode(string json, string expected)
    {
        var catalog = CreateStandardCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.ImportPublicKey(DefaultSecretKeyTypeCatalog, element);

        Assert.False(result.IsValid);
        Assert.Equal(expected, result.FailureCode);
        Assert.NotNull(result.FailureReason);
        Assert.Null(result.SecretKey);
    }

    [Fact]
    public void ImportPublicKey_WhenPublicKeyInvalid_CarriesException()
    {
        var catalog = CreateStandardCatalog();
        var element = JsonElement.Parse("""{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}""");

        var result = catalog.ImportPublicKey(DefaultSecretKeyTypeCatalog, element);

        Assert.NotNull(result.Exception);
    }

    [Fact]
    public void ImportPublicKey_WhenElementIsNotObject_ThrowsArgumentException()
    {
        var catalog = CreateStandardCatalog();
        var element = JsonElement.Parse("[]");

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.ImportPublicKey(DefaultSecretKeyTypeCatalog, element)
        );

        Assert.Equal("element", exception.ParamName);
    }

    [Fact]
    public void TryImportPublicKey_WhenPublicEccJwk_ReturnsTrue()
    {
        var catalog = CreateStandardCatalog();
        var element = ExportEccPublicJwk("k1");

        var result = catalog.TryImportPublicKey(
            DefaultSecretKeyTypeCatalog,
            element,
            out var secretKey
        );

        Assert.True(result);
        Assert.Equal("k1", secretKey?.Metadata.KeyId);
    }

    [Fact]
    public void TryImportPublicKey_WhenSymmetricJwk_ReturnsFalse()
    {
        var catalog = CreateStandardCatalog();
        var element = JsonElement.Parse("""{"kty":"oct","k":"AQID"}""");

        var result = catalog.TryImportPublicKey(
            DefaultSecretKeyTypeCatalog,
            element,
            out var secretKey
        );

        Assert.False(result);
        Assert.Null(secretKey);
    }

    [Theory]
    [InlineData("\"AAAA\"")]
    [InlineData("1")]
    [InlineData("null")]
    [InlineData("[]")]
    public void TryImportPublicKey_WhenTheElementIsNotAnObject_ReturnsFalse(string json)
    {
        var catalog = CreateStandardCatalog();
        var element = JsonElement.Parse(json);

        var result = catalog.TryImportPublicKey(
            DefaultSecretKeyTypeCatalog,
            element,
            out var secretKey
        );

        Assert.False(result);
        Assert.Null(secretKey);
    }

    #endregion

    #region TryReadJsonWebKeySet Tests

    private static JsonElement CreateSetDocument(params string[] keys) =>
        JsonElement.Parse($$"""{"keys":[{{string.Join(",", keys)}}]}""");

    [Theory]
    [InlineData(JsonWebKeySetReadMode.Lenient)]
    [InlineData(JsonWebKeySetReadMode.Strict)]
    public void TryReadJsonWebKeySet_WhenValidKeys_KeepsEachInOrder(JsonWebKeySetReadMode mode)
    {
        var catalog = CreateStandardCatalog();
        var first = ExportEccPublicJwk("k1").GetRawText();
        var document = CreateSetDocument(first, """{"kty":"XYZ","kid":"k2"}""");

        var result = catalog.TryReadJsonWebKeySet(document, mode, out var keySet);

        Assert.True(result);
        Assert.Equal(["k1", "k2"], keySet?.Keys.Select(key => key.KeyId));
    }

    [Theory]
    [InlineData(JsonWebKeySetReadMode.Lenient, true, 1)]
    [InlineData(JsonWebKeySetReadMode.Strict, false, 0)]
    public void TryReadJsonWebKeySet_WhenMalformedKey_FollowsMode(
        JsonWebKeySetReadMode mode,
        bool expected,
        int expectedCount
    )
    {
        var catalog = CreateStandardCatalog();
        var first = ExportEccPublicJwk("k1").GetRawText();
        var document = CreateSetDocument(first, "7", """{"crv":"P-256"}""");

        var result = catalog.TryReadJsonWebKeySet(document, mode, out var keySet);

        Assert.Equal(expected, result);
        Assert.Equal(expectedCount, keySet?.Keys.Length ?? 0);
    }

    [Theory]
    [InlineData(JsonWebKeySetReadMode.Lenient)]
    [InlineData(JsonWebKeySetReadMode.Strict)]
    public void TryReadJsonWebKeySet_WhenKeyCarriesPrivateMember_ReturnsFalse(
        JsonWebKeySetReadMode mode
    )
    {
        var catalog = CreateStandardCatalog();
        var document = CreateSetDocument("""{"kty":"oct","k":"AQID"}""");

        var result = catalog.TryReadJsonWebKeySet(document, mode, out var keySet);

        Assert.False(result);
        Assert.Null(keySet);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("""{"keys":{}}""")]
    [InlineData("""{"other":[]}""")]
    public void TryReadJsonWebKeySet_WhenNoKeysArray_ReturnsFalse(string json)
    {
        var catalog = CreateStandardCatalog();
        var document = JsonElement.Parse(json);

        var result = catalog.TryReadJsonWebKeySet(
            document,
            JsonWebKeySetReadMode.Lenient,
            out var keySet
        );

        Assert.False(result);
        Assert.Null(keySet);
    }

    #endregion

    #region TryImportPublicKeys Tests

    [Theory]
    [InlineData(JsonWebKeySetReadMode.Lenient, true, 2)]
    [InlineData(JsonWebKeySetReadMode.Strict, false, 0)]
    public void TryImportPublicKeys_WhenKeyCannotBeImported_FollowsMode(
        JsonWebKeySetReadMode mode,
        bool expected,
        int expectedCount
    )
    {
        var catalog = CreateStandardCatalog();
        var first = ExportEccPublicJwk("k1").GetRawText();
        var second = ExportEccPublicJwk("k2").GetRawText();
        var document = CreateSetDocument(first, """{"kty":"XYZ","kid":"k3"}""", second);
        Assert.True(
            catalog.TryReadJsonWebKeySet(document, JsonWebKeySetReadMode.Strict, out var keySet)
        );

        var result = catalog.TryImportPublicKeys(
            DefaultSecretKeyTypeCatalog,
            keySet,
            mode,
            out var secretKeys
        );

        Assert.Equal(expected, result);
        Assert.Equal(expectedCount, secretKeys?.Count ?? 0);
    }

    [Fact]
    public void TryImportPublicKeys_WhenEveryKeyImports_KeepsOrder()
    {
        var catalog = CreateStandardCatalog();
        var first = ExportEccPublicJwk("k1").GetRawText();
        var second = ExportEccPublicJwk("k2").GetRawText();
        var document = CreateSetDocument(first, second);
        Assert.True(
            catalog.TryReadJsonWebKeySet(document, JsonWebKeySetReadMode.Strict, out var keySet)
        );

        var result = catalog.TryImportPublicKeys(
            DefaultSecretKeyTypeCatalog,
            keySet,
            JsonWebKeySetReadMode.Strict,
            out var secretKeys
        );

        Assert.True(result);
        Assert.Equal(["k1", "k2"], secretKeys?.Select(key => key.Metadata.KeyId));
    }

    #endregion
}
