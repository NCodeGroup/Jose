// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jose.Json.Tests;

public class JsonElementsStringTests
{
    [Theory]
    [InlineData("""{"name":"value"}""", "value")]
    [InlineData("""{"name":""}""", "")]
    [InlineData("""{"other":"value"}""", null)]
    [InlineData("""{"name":1}""", null)]
    [InlineData("""{"name":null}""", null)]
    [InlineData("""{"name":["value"]}""", null)]
    [InlineData("""["name"]""", null)]
    [InlineData("\"name\"", null)]
    public void GetStringOrNull_ReturnsTheStringMemberOrNull(string json, string? expected)
    {
        var element = JsonElement.Parse(json);

        var value = element.GetStringOrNull("name");

        Assert.Equal(expected, value);
    }

    [Fact]
    public void GetStringOrNull_WhenTheNameIsNull_Throws()
    {
        var element = JsonElement.Parse("{}");

        Assert.Throws<ArgumentNullException>(() => element.GetStringOrNull(null!));
    }

    [Fact]
    public void TryGetNonEmptyString_WhenTheMemberIsANonEmptyString_ReturnsIt()
    {
        var element = JsonElement.Parse("""{"name":"value"}""");

        var result = element.TryGetNonEmptyString("name", out var value);

        Assert.True(result);
        Assert.Equal("value", value);
    }

    [Theory]
    [InlineData("""{"name":""}""")]
    [InlineData("""{"other":"value"}""")]
    [InlineData("""{"name":1}""")]
    [InlineData("""{"name":null}""")]
    [InlineData("""["name"]""")]
    public void TryGetNonEmptyString_WhenTheMemberIsMissingEmptyOrNotAString_ReturnsFalse(
        string json
    )
    {
        var element = JsonElement.Parse(json);

        var result = element.TryGetNonEmptyString("name", out var value);

        Assert.False(result);
        Assert.Null(value);
    }

    [Fact]
    public void TryGetNonEmptyString_WhenTheNameIsNull_Throws()
    {
        var element = JsonElement.Parse("{}");

        Assert.Throws<ArgumentNullException>(() => element.TryGetNonEmptyString(null!, out _));
    }
}
