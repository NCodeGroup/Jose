// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// Proves that <see cref="SpecificationDisclosure"/> reads a data file's entry for a disclosure.
/// </summary>
public sealed class SpecificationDisclosureTests
{
    /// <summary>
    /// Creates the disclosure of a data file's entry, given as JSON.
    /// </summary>
    private static SpecificationDisclosure Parse(string json) => new(JsonElement.Parse(json));

    #region Digest Property Tests

    [Fact]
    public void Digest_WhenTheMemberIsMissing_IsNull()
    {
        var disclosure = Parse("""{"contents":["s","v"]}""");

        Assert.Null(disclosure.Digest);
    }

    [Fact]
    public void Digest_WhenTheMemberIsAString_IsThatString()
    {
        var disclosure = Parse("""{"digest":"AA","contents":["s","v"]}""");

        Assert.Equal("AA", disclosure.Digest);
    }

    #endregion

    #region Encoded Property Tests

    [Fact]
    public void Encoded_WhenTheMemberIsMissing_IsNull()
    {
        var disclosure = Parse("""{"contents":["s","v"]}""");

        Assert.Null(disclosure.Encoded);
    }

    [Fact]
    public void Encoded_WhenTheMemberIsAString_IsThatString()
    {
        var disclosure = Parse("""{"disclosure":"WyJzIiwidiJd","contents":["s","v"]}""");

        Assert.Equal("WyJzIiwidiJd", disclosure.Encoded);
    }

    #endregion

    #region Contents Property Tests

    [Fact]
    public void Contents_WhenRead_IsTheArray()
    {
        var disclosure = Parse("""{"contents":["s","v"]}""");

        Assert.Equal(2, disclosure.Contents.GetArrayLength());
    }

    #endregion

    #region Salt Property Tests

    [Fact]
    public void Salt_WhenRead_IsTheFirstElement()
    {
        var disclosure = Parse("""{"contents":["s","name","v"]}""");

        Assert.Equal("s", disclosure.Salt);
    }

    #endregion

    #region ClaimName Property Tests

    [Fact]
    public void ClaimName_WhenTheContentsHaveThreeElements_IsTheSecond()
    {
        var disclosure = Parse("""{"contents":["s","name","v"]}""");

        Assert.Equal("name", disclosure.ClaimName);
    }

    [Fact]
    public void ClaimName_WhenTheContentsHaveTwoElements_IsNull()
    {
        var disclosure = Parse("""{"contents":["s","v"]}""");

        Assert.Null(disclosure.ClaimName);
    }

    #endregion

    #region Value Property Tests

    [Theory]
    [InlineData("""{"contents":["s","name",{"a":1}]}""")]
    [InlineData("""{"contents":["s",{"a":1}]}""")]
    public void Value_WhenRead_IsTheLastElement(string json)
    {
        var disclosure = Parse(json);

        Assert.Equal(1, disclosure.Value.GetProperty("a").GetInt32());
    }

    #endregion
}
