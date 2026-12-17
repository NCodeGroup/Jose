// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace NCode.Jwk.Tests;

public class JsonWebKeyTests
{
    [Fact]
    public void Parse_ExposesStandardMembersAndKeyMaterialByName()
    {
        var jwk = JsonWebKey.Parse(
            """{"kty":"RSA","use":"sig","alg":"RS256","kid":"k1","n":"bW9k","e":"AQAB"}"""
        );

        Assert.Equal("RSA", jwk.KeyType);
        Assert.Equal("sig", jwk.PublicKeyUse);
        Assert.Equal("RS256", jwk.Algorithm);
        Assert.Equal("k1", jwk.KeyId);
        Assert.Equal("bW9k", jwk.GetMember("n"));
        Assert.Equal("AQAB", jwk.GetMember("e"));
    }

    [Fact]
    public void Parse_WhenMissingKeyType_ReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKey.Parse("""{"n":"bW9k","e":"AQAB"}""")
        );

        Assert.Equal("json", exception.ParamName);
    }

    [Fact]
    public void Parse_WhenNotAnObject_ReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() => JsonWebKey.Parse("[]"));

        Assert.Equal("json", exception.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("""{"kty":"oct"}x""")]
    public void Parse_WhenTheTextIsNotJson_ReportsParamNameJson(string json)
    {
        var exception = Assert.Throws<ArgumentException>(() => JsonWebKey.Parse(json));

        Assert.Equal("json", exception.ParamName);
        Assert.StartsWith(
            "The JWK is not valid JSON.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.IsAssignableFrom<JsonException>(exception.InnerException);
    }

    // Each JWK escapes a UTF-16 surrogate that is not half of a pair: in its kty, in another member or in a member's
    // name.
    [Theory]
    [InlineData("""{"kty":"\ud800"}""")]
    [InlineData("""{"kty":"EC","kid":"\udc00"}""")]
    [InlineData("""{"\udc00":1,"kty":"EC"}""")]
    public void Parse_WhenTheTextEscapesAnUnpairedSurrogate_ReportsParamNameJson(string json)
    {
        var exception = Assert.Throws<ArgumentException>(() => JsonWebKey.Parse(json));

        Assert.Equal("json", exception.ParamName);
        Assert.StartsWith(
            "The JWK escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Parse_WhenTheTextHoldsAnUnpairedSurrogate_ReportsParamNameJson()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKey.Parse("{\"kty\":\"EC\",\"kid\":\"\uD800\"}")
        );

        Assert.Equal("json", exception.ParamName);
        Assert.StartsWith(
            "The JWK holds a UTF-16 surrogate that is not half of a pair.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.Null(exception.InnerException);
    }

    [Fact]
    public void Constructor_WhenTheElementEscapesAnUnpairedSurrogate_ReportsParamNameElement()
    {
        var element = JsonElement.Parse("""{"kty":"EC","kid":"\ud800"}""");

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKey(element));

        Assert.Equal("element", exception.ParamName);
        Assert.StartsWith(
            "The JWK escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Deserialize_WhenKeyEscapesAnUnpairedSurrogate_ThrowsJsonExceptionCarryingTheRefusal()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<JsonWebKey>("""{"kty":"EC","kid":"\ud800"}""")
        );

        var refusal = Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Null(refusal.ParamName);
        Assert.Equal(
            "The JWK escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message
        );
    }

    [Fact]
    public void Serialize_RoundTripsThroughSystemTextJson()
    {
        const string json = """{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","kid":"k2"}""";
        var jwk = JsonSerializer.Deserialize<JsonWebKey>(json);
        Assert.NotNull(jwk);

        var reserialized = JsonSerializer.Serialize(jwk);
        var jsonElement = JsonElement.Parse(reserialized);
        var root = jsonElement;

        Assert.Equal("EC", root.GetProperty("kty").GetString());
        Assert.Equal("P-256", root.GetProperty("crv").GetString());
        Assert.Equal("k2", root.GetProperty("kid").GetString());
    }

    [Theory]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","d":"c2VjcmV0"}""", "d")]
    [InlineData("""{"kty":"RSA","n":"bW9k","e":"AQAB","p":"c2VjcmV0"}""", "p")]
    [InlineData("""{"kty":"oct","k":"c2VjcmV0"}""", "k")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-44","pub":"AQID","priv":"c2VjcmV0"}""", "priv")]
    [InlineData("""{"kty":"XYZ","d":"c2VjcmV0"}""", "d")]
    [InlineData(
        """{"kty":"RSA","n":"bW9k","e":"AQAB","oth":[{"r":"c2VjcmV0","d":"c2VjcmV0","t":"c2VjcmV0"}]}""",
        "oth"
    )]
    [InlineData("""{"kty":"RSA","n":"bW9k","e":"AQAB","oth":null}""", "oth")]
    [InlineData("""{"kty":"RSA","n":"bW9k","e":"AQAB","oth":{}}""", "oth")]
    [InlineData("""{"kty":"RSA","n":"bW9k","e":"AQAB","oth":"c2VjcmV0"}""", "oth")]
    [InlineData("""{"kty":"RSA","n":"bW9k","e":"AQAB","oth":[],"d":"c2VjcmV0"}""", "d")]
    public void Parse_WhenKeyCarriesPrivateMember_ReportsParamNameJsonAndTheMemberNotItsValue(
        string json,
        string member
    )
    {
        var exception = Assert.Throws<ArgumentException>(() => JsonWebKey.Parse(json));

        Assert.Equal("json", exception.ParamName);
        Assert.Contains($"'{member}'", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("c2VjcmV0", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Constructor_WhenElementCarriesPrivateMember_Throws()
    {
        var element = JsonElement.Parse(
            """{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","d":"c2VjcmV0"}"""
        );

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKey(element));

        Assert.Equal("element", exception.ParamName);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Constructor_WhenMembersCarryPrivateMember_ReportsParamNameMembers()
    {
        var members = new JsonObject
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = "eA",
            ["y"] = "eQ",
            ["d"] = "c2VjcmV0",
        };

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKey(members));

        Assert.Equal("members", exception.ParamName);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Constructor_WhenMembersLackKeyType_ReportsParamNameMembers()
    {
        var members = new JsonObject { ["n"] = "bW9k", ["e"] = "AQAB" };

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKey(members));

        Assert.Equal("members", exception.ParamName);
    }

    [Fact]
    public void Deserialize_WhenKeyCarriesPrivateMember_ThrowsJsonExceptionCarryingTheRefusal()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<JsonWebKey>(
                """{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","d":"c2VjcmV0"}"""
            )
        );

        var refusal = Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Null(refusal.ParamName);
        Assert.Equal(refusal.Message, exception.Message);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("c2VjcmV0", exception.Message, StringComparison.Ordinal);
        Assert.Equal("$", exception.Path);
    }

    [Fact]
    public void Deserialize_WhenKeyLacksKeyType_ThrowsJsonExceptionCarryingTheRefusal()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<JsonWebKey>("""{"n":"bW9k","e":"AQAB"}""")
        );

        var refusal = Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Null(refusal.ParamName);
        Assert.Contains("'kty'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Deserialize_WhenKeyIsAPropertyValue_ReportsItsPath()
    {
        var exception = Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<Dictionary<string, JsonWebKey>>(
                """{"holder":{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","d":"c2VjcmV0"}}"""
            )
        );

        Assert.IsType<ArgumentException>(exception.InnerException);
        Assert.Equal("$.holder", exception.Path);
    }

    [Fact]
    public void Parse_WhenOctKeyCarriesOnlyMetadata_HoldsIt()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"oct","kid":"o","alg":"HS256"}""");

        Assert.Equal("oct", jwk.KeyType);
        Assert.Equal("o", jwk.KeyId);
    }

    [Theory]
    [InlineData("""{"kty":"RSA","kid":"r","n":"bW9k","e":"AQAB","oth":[]}""")]
    [InlineData("""{"kty":"EC","kid":"r","crv":"P-256","x":"eA","y":"eQ","oth":[]}""")]
    public void Parse_WhenOthIsAnEmptyArray_HoldsTheKeyAndTheMember(string json)
    {
        var jwk = JsonWebKey.Parse(json);

        Assert.Equal("r", jwk.KeyId);
        Assert.Equal(JsonValueKind.Array, jwk.AsElement().GetProperty("oth").ValueKind);
        Assert.Contains("\"oth\":[]", jwk.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_WhenOthIsAnEmptyArrayAndAnotherWithAPrime_ReportsTheMember()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKey.Parse(
                """{"kty":"RSA","n":"bW9k","e":"AQAB","oth":[],"oth":[{"r":"c2VjcmV0"}]}"""
            )
        );

        Assert.Equal("json", exception.ParamName);
        Assert.Contains("'oth'", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("c2VjcmV0", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenOthIsAnEmptyArray_ReturnsFalse()
    {
        var element = JsonElement.Parse("""{"kty":"RSA","n":"bW9k","e":"AQAB","oth":[]}""");

        Assert.False(JsonWebKey.ContainsPrivateKeyMaterial(element, null));
        Assert.False(JsonWebKey.ContainsPrivateKeyMaterial(element, JsonWebKeyTypeDescriptors.Rsa));
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenOthListsAPrime_ReturnsTrue()
    {
        var element = JsonElement.Parse(
            """{"kty":"RSA","n":"bW9k","e":"AQAB","oth":[{"r":"AQ","d":"AQ","t":"AQ"}]}"""
        );

        Assert.True(JsonWebKey.ContainsPrivateKeyMaterial(element, null));
        Assert.True(JsonWebKey.ContainsPrivateKeyMaterial(element, JsonWebKeyTypeDescriptors.Rsa));
    }

    [Fact]
    public void TryGetMember_WhenTheMemberIsAString_ReturnsTrueAndTheValue()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"RSA","kid":"k1","n":"bW9k","e":"AQAB"}""");

        Assert.True(jwk.TryGetMember("n", out var value));
        Assert.Equal(4, value.Length);
        Assert.Equal("bW9k", value);
    }

    [Fact]
    public void TryGetMember_WhenTheMemberIsAbsent_ReturnsFalseAndNull()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"RSA","n":"bW9k","e":"AQAB"}""");

        Assert.False(jwk.TryGetMember("kid", out var value));
        Assert.Null(value);
    }

    [Fact]
    public void TryGetMember_WhenTheMemberIsNotAString_ReturnsFalseAndNull()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"oct","kid":"o","key_ops":["sign"]}""");

        Assert.False(jwk.TryGetMember("key_ops", out var value));
        Assert.Null(value);
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenStandardPrivateMember_ReturnsTrue()
    {
        var element = JsonElement.Parse("""{"kty":"XYZ","pub":"AQID","d":"BAUG"}""");

        Assert.True(JsonWebKey.ContainsPrivateKeyMaterial(element, null));
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenOnlyPublicMembers_ReturnsFalse()
    {
        var element = JsonElement.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}""");

        Assert.False(JsonWebKey.ContainsPrivateKeyMaterial(element, JsonWebKeyTypeDescriptors.Ec));
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenElementIsNotAnObject_Throws()
    {
        var element = JsonElement.Parse("[]");

        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKey.ContainsPrivateKeyMaterial(element, null)
        );

        Assert.Equal("element", exception.ParamName);
        Assert.StartsWith(
            "The JWK is not a JSON object.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ToString_WhenKeyHasKid_NamesKeyTypeAndKeyIdOnly()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","kid":"k1"}""");

        Assert.Equal("JsonWebKey { kty = EC, kid = k1 }", jwk.ToString());
    }

    [Fact]
    public void ToString_WhenKeyHasNoKid_NamesKeyTypeOnly()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}""");

        Assert.Equal("JsonWebKey { kty = EC }", jwk.ToString());
    }

    [Fact]
    public void WithKeyId_WhenKeyHasNoKid_AddsTheKidAndKeepsEveryOtherMember()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","use":"sig"}""");

        var named = jwk.WithKeyId("k1");

        Assert.Equal("k1", named.KeyId);
        Assert.Equal("EC", named.KeyType);
        Assert.Equal("P-256", named.GetMember("crv"));
        Assert.Equal("eA", named.GetMember("x"));
        Assert.Equal("eQ", named.GetMember("y"));
        Assert.Equal("sig", named.PublicKeyUse);
    }

    [Fact]
    public void WithKeyId_WhenKeyHasAKid_ReplacesTheKid()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","kid":"old"}""");

        var named = jwk.WithKeyId("new");

        var members = JsonElement.Parse(named.ToJsonString()).EnumerateObject();
        var kidCount = members.Count(member => member.Name == "kid");

        Assert.Equal("new", named.KeyId);
        Assert.Equal("eA", named.GetMember("x"));
        Assert.Equal(1, kidCount);
    }

    [Fact]
    public void WithKeyId_LeavesTheOriginalKeyUnchanged()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","kid":"old"}""");

        _ = jwk.WithKeyId("new");

        Assert.Equal("old", jwk.KeyId);
    }

    [Fact]
    public void WithKeyId_WhenRsaKey_KeepsTheDescriptor()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"RSA","n":"bW9k","e":"AQAB"}""");

        var named = jwk.WithKeyId("k1");

        Assert.NotNull(named.KeyTypeDescriptor);
        Assert.Same(jwk.KeyTypeDescriptor, named.KeyTypeDescriptor);
        Assert.Equal(jwk.ComputeThumbprint(), named.ComputeThumbprint());
    }

    [Fact]
    public void WithKeyId_WhenKeyIdIsEmpty_Throws()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}""");

        Assert.Throws<ArgumentException>(() => jwk.WithKeyId(string.Empty));
    }

    [Fact]
    public void WithKeyId_WhenKeyIdIsNull_Throws()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}""");

        Assert.Throws<ArgumentNullException>(() => jwk.WithKeyId(null!));
    }

    [Fact]
    public void JsonWebKeySet_RoundTripsKeys()
    {
        const string json =
            """{"keys":[{"kty":"RSA","n":"bW9k","e":"AQAB","kid":"a"},{"kty":"oct","kid":"b"}]}""";

        var set = JsonSerializer.Deserialize<JsonWebKeySet>(json);
        Assert.NotNull(set);

        Assert.Equal(2, set.Keys.Length);
        Assert.True(set.TryGetKey("a", out var first));
        Assert.Equal("RSA", first.KeyType);

        var reserialized = JsonSerializer.Serialize(set);
        var jsonElement = JsonElement.Parse(reserialized);
        Assert.Equal(2, jsonElement.GetProperty("keys").GetArrayLength());
    }
}
