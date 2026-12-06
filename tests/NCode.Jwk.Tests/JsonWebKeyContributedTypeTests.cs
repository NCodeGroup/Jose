// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using Xunit;

namespace NCode.Jwk.Tests;

public class JsonWebKeyContributedTypeTests
{
    private static JsonWebKeyTypeDescriptor XkpType { get; } = new("XKP", ["pub"], ["sk"]);

    private static JsonWebKey CreateXkp(string json) => new(JsonElement.Parse(json), XkpType);

    [Fact]
    public void ComputeThumbprint_WhenContributedType_UsesItsMembers()
    {
        var jwk = CreateXkp("""{"kty":"XKP","pub":"AQID","kid":"a"}""");

        var canonical = """{"kty":"XKP","pub":"AQID"}""";
        var expected = BinaryTextEncoding.EncodeToString(
            SHA256.HashData(SecureEncoding.UTF8.GetBytes(canonical)),
            BinaryTextFormat.Base64UrlStrict
        );

        Assert.Equal(expected, jwk.ComputeThumbprint());
    }

    [Fact]
    public void ContainsPrivateKeyMaterial_WhenContributedPrivateMember_ReturnsTrueOnlyWithItsDescriptor()
    {
        var element = JsonElement.Parse("""{"kty":"XKP","pub":"AQID","sk":"BAUG"}""");

        Assert.True(JsonWebKey.ContainsPrivateKeyMaterial(element, XkpType));
        Assert.False(JsonWebKey.ContainsPrivateKeyMaterial(element, null));
    }

    [Fact]
    public void Constructor_WhenContributedPrivateMember_Throws()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            CreateXkp("""{"kty":"XKP","pub":"AQID","sk":"BAUG"}""")
        );

        Assert.Equal("element", exception.ParamName);
        Assert.Contains("'sk'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ConstructorFromMembers_WhenContributedPrivateMember_ReportsParamNameMembers()
    {
        var members = new JsonObject
        {
            ["kty"] = "XKP",
            ["pub"] = "AQID",
            ["sk"] = "BAUG",
        };

        var exception = Assert.Throws<ArgumentException>(() => new JsonWebKey(members, XkpType));

        Assert.Equal("members", exception.ParamName);
        Assert.Contains("'sk'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_WhenContributedPrivateMemberAndNoDescriptor_HoldsTheMember()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"XKP","pub":"AQID","sk":"BAUG"}""");

        Assert.Null(jwk.KeyTypeDescriptor);
        Assert.Equal("BAUG", jwk.GetMember("sk"));
    }

    [Fact]
    public void Constructor_WhenContributedTypeCarriesStandardPrivateName_Throws()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            CreateXkp("""{"kty":"XKP","pub":"AQID","d":"BAUG"}""")
        );

        Assert.Equal("element", exception.ParamName);
        Assert.Contains("'d'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Constructor_WhenDescriptorNameDiffers_Throws()
    {
        var element = JsonElement.Parse("""{"kty":"RSA","n":"AQ","e":"AQAB"}""");

        Assert.Throws<ArgumentException>(() => new JsonWebKey(element, XkpType));
    }

    [Fact]
    public void ComputeThumbprint_WhenAkp_IncludesAlg()
    {
        var jwk = JsonWebKey.Parse("""{"kty":"AKP","alg":"ML-DSA-44","pub":"AQID"}""");

        var canonical = """{"alg":"ML-DSA-44","kty":"AKP","pub":"AQID"}""";
        var expected = BinaryTextEncoding.EncodeToString(
            SHA256.HashData(SecureEncoding.UTF8.GetBytes(canonical)),
            BinaryTextFormat.Base64UrlStrict
        );

        Assert.Equal(expected, jwk.ComputeThumbprint());
    }
}
