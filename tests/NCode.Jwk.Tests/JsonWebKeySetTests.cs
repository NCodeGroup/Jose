// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Xunit;

namespace NCode.Jwk.Tests;

public class JsonWebKeySetTests
{
    private static JsonWebKeyTypeDescriptor XkpType { get; } = new("XKP", ["pub"], ["sk"]);

    private const string KeySetJson =
        """{"keys":[{"kty":"XKP","pub":"AQID","kid":"x"},{"kty":"RSA","n":"AQ","e":"AQAB","kid":"r"}]}""";

    private const string ContributedPrivateKeySetJson =
        """{"keys":[{"kty":"XKP","pub":"AQID","sk":"BAUG","kid":"x"},{"kty":"RSA","n":"AQ","e":"AQAB","kid":"r"}]}""";

    private const string StandardPrivateKeySetJson =
        """{"keys":[{"kty":"RSA","n":"AQ","e":"AQAB","d":"AQ","kid":"p"},{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","kid":"e"}]}""";

    private const string EmptyOthKeySetJson =
        """{"keys":[{"kty":"RSA","n":"AQ","e":"AQAB","oth":[],"kid":"r"},{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","oth":[],"kid":"e"}]}""";

    private const string OthPrimeKeySetJson =
        """{"keys":[{"kty":"RSA","n":"AQ","e":"AQAB","oth":[{"r":"AQ","d":"AQ","t":"AQ"}],"kid":"r"},{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","oth":[],"kid":"e"}]}""";

    [Fact]
    public void Parse_WhenDescriptorSupplied_TypesTheContributedKey()
    {
        var set = JsonWebKeySet.Parse(KeySetJson, [XkpType]);

        Assert.True(set.TryGetKey("x", out var key));
        Assert.Same(XkpType, key.KeyTypeDescriptor);
    }

    [Fact]
    public void Parse_WhenKeyCarriesContributedPrivateMember_RefusesTheWholeSetAndReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse(ContributedPrivateKeySetJson, [XkpType])
        );

        Assert.Equal("json", exception.ParamName);
        Assert.Contains("'sk'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_WhenKeyCarriesStandardPrivateMember_RefusesTheWholeSetAndReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse(StandardPrivateKeySetJson)
        );

        Assert.Equal("json", exception.ParamName);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_WhenEachKeyCarriesAnEmptyOth_HoldsEveryKey()
    {
        var set = JsonWebKeySet.Parse(EmptyOthKeySetJson);

        Assert.Equal(["r", "e"], set.Keys.Select(key => key.KeyId));
    }

    [Fact]
    public void Deserialize_WhenEachKeyCarriesAnEmptyOth_HoldsEveryKey()
    {
        var set = JsonSerializer.Deserialize<JsonWebKeySet>(EmptyOthKeySetJson);

        Assert.NotNull(set);
        Assert.Equal(["r", "e"], set.Keys.Select(key => key.KeyId));
    }

    [Fact]
    public void Parse_WhenAKeysOthListsAPrime_RefusesTheWholeSet()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse(OthPrimeKeySetJson)
        );

        Assert.Equal("json", exception.ParamName);
        Assert.Contains("'oth'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_WhenKeysArrayMissing_ReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse("""{"keys":{}}""")
        );

        Assert.Equal("json", exception.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("""{"keys":[]}x""")]
    public void Parse_WhenTheTextIsNotJson_ReportsParamNameJson(string json)
    {
        var exception = Assert.Throws<ArgumentException>(() => JsonWebKeySet.Parse(json));
        var withDescriptors = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse(json, [XkpType])
        );

        Assert.Equal("json", exception.ParamName);
        Assert.StartsWith(
            "The JWK Set is not valid JSON.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.IsAssignableFrom<JsonException>(exception.InnerException);
        Assert.Equal("json", withDescriptors.ParamName);
        Assert.IsAssignableFrom<JsonException>(withDescriptors.InnerException);
    }

    // Each JWK Set escapes a UTF-16 surrogate that is not half of a pair: in a key's kid, in a member's name or in a
    // key's kty.
    [Theory]
    [InlineData("""{"keys":[{"kty":"EC","kid":"\ud800"}]}""")]
    [InlineData("""{"\udc00":1,"keys":[]}""")]
    [InlineData("""{"keys":[{"kty":"\ud800"}]}""")]
    public void Parse_WhenTheTextEscapesAnUnpairedSurrogate_ReportsParamNameJson(string json)
    {
        var exception = Assert.Throws<ArgumentException>(() => JsonWebKeySet.Parse(json));
        var withDescriptors = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse(json, [XkpType])
        );

        Assert.Equal("json", exception.ParamName);
        Assert.StartsWith(
            "The JWK Set escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.Equal("json", withDescriptors.ParamName);
        Assert.Equal(exception.Message, withDescriptors.Message);
    }

    [Fact]
    public void Parse_WhenTheTextHoldsAnUnpairedSurrogate_ReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKeySet.Parse("{\"keys\":[],\"a\":\"\uDC00\"}")
        );

        Assert.Equal("json", exception.ParamName);
        Assert.StartsWith(
            "The JWK Set holds a UTF-16 surrogate that is not half of a pair.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.Null(exception.InnerException);
    }

    [Fact]
    public void Constructor_WhenTheElementEscapesAnUnpairedSurrogate_ReportsParamNameElement()
    {
        var element = JsonElement.Parse("""{"keys":[],"a":"\ud800"}""");

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKeySet(element));

        Assert.Equal("element", exception.ParamName);
        Assert.StartsWith(
            "The JWK Set escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Deserialize_WhenTheSetEscapesAnUnpairedSurrogate_ThrowsJsonExceptionCarryingTheRefusal()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<JsonWebKeySet>("""{"keys":[{"kty":"EC","kid":"\ud800"}]}""")
        );

        var refusal = Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Null(refusal.ParamName);
        Assert.Equal(
            "The JWK Set escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message
        );
    }

    [Fact]
    public void Constructor_WhenKeyCarriesStandardPrivateMember_Throws()
    {
        var element = JsonElement.Parse(StandardPrivateKeySetJson);

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKeySet(element));

        Assert.Equal("element", exception.ParamName);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Constructor_WithDescriptors_WhenKeyCarriesContributedPrivateMember_ReportsParamNameElement()
    {
        var element = JsonElement.Parse(ContributedPrivateKeySetJson);

        var exception = Assert.Throws<ArgumentException>(() =>
            new JsonWebKeySet(element, [XkpType])
        );

        Assert.Equal("element", exception.ParamName);
        Assert.Contains("'sk'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Deserialize_WhenKeyCarriesStandardPrivateMember_ThrowsJsonExceptionCarryingTheRefusal()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<JsonWebKeySet>(StandardPrivateKeySetJson)
        );

        var refusal = Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Null(refusal.ParamName);
        Assert.Equal(refusal.Message, exception.Message);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
        Assert.Equal("$", exception.Path);
    }

    [Fact]
    public void Deserialize_WhenKeysArrayMissing_ThrowsJsonExceptionCarryingTheRefusal()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<JsonWebKeySet>("""{"keys":{}}""")
        );

        var refusal = Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Null(refusal.ParamName);
        Assert.Contains("'keys'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ToString_WhenSetHasKeys_NamesTheCountAndEachKeysTextFormOnly()
    {
        var set = JsonWebKeySet.Parse(KeySetJson);

        Assert.Equal(
            "JsonWebKeySet { count = 2, keys = [JsonWebKey { kty = XKP, kid = x }, JsonWebKey { kty = RSA, kid = r }] }",
            set.ToString()
        );
    }

    [Fact]
    public void ToString_WhenEmpty_NamesNoKey()
    {
        Assert.Equal("JsonWebKeySet { count = 0, keys = [] }", JsonWebKeySet.Empty.ToString());
    }

    [Fact]
    public void Parse_WhenDescriptorSupplied_KeepsStandardDescriptors()
    {
        var set = JsonWebKeySet.Parse(KeySetJson, [XkpType]);

        Assert.True(set.TryGetKey("r", out var key));
        Assert.Same(JsonWebKeyTypeDescriptors.Rsa, key.KeyTypeDescriptor);
    }

    [Fact]
    public void TryGetKey_WhenNoKeyHasTheKid_ReturnsFalseAndNull()
    {
        var set = JsonWebKeySet.Parse(KeySetJson);

        Assert.False(set.TryGetKey("missing", out var key));
        Assert.Null(key);
    }

    [Fact]
    public void Parse_WhenNoDescriptorSupplied_LeavesContributedKeyUntyped()
    {
        var set = JsonWebKeySet.Parse(KeySetJson);

        Assert.True(set.TryGetKey("x", out var key));
        Assert.Null(key.KeyTypeDescriptor);
    }

    [Fact]
    public void Parse_WhenDescriptorNamesStandardType_UsesIt()
    {
        var custom = new JsonWebKeyTypeDescriptor(JsonWebKeyTypes.Rsa, ["e", "n"], ["d"]);

        var set = JsonWebKeySet.Parse(KeySetJson, [custom]);

        Assert.True(set.TryGetKey("r", out var key));
        Assert.Same(custom, key.KeyTypeDescriptor);
    }

    [Fact]
    public void Constructor_WhenDescriptorNamesRepeat_Throws()
    {
        var element = JsonElement.Parse(KeySetJson);

        Assert.Throws<ArgumentException>(() =>
            new JsonWebKeySet(element, [XkpType, new JsonWebKeyTypeDescriptor("XKP", ["pub"], [])])
        );
    }

    [Fact]
    public void Constructor_WhenDescriptorIsNull_Throws()
    {
        var element = JsonElement.Parse(KeySetJson);

        Assert.Throws<ArgumentException>(() => new JsonWebKeySet(element, [XkpType, null!]));
    }

    [Fact]
    public void Parse_WhenKeyTypeEmpty_SkipsTheKey()
    {
        var set = JsonWebKeySet.Parse("""{"keys":[{"kty":""},{"kty":"oct","kid":"o"}]}""");

        Assert.Single(set.Keys);
    }
}
