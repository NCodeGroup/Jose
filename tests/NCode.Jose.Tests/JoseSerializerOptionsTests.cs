// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NCode.Jose.Tests;

public class JoseSerializerOptionsTests
{
    #region MaxDecompressedSizeBytes Property Tests

    [Fact]
    public void MaxDecompressedSizeBytes_WhenNotSet_IsOneMebibyte()
    {
        var options = new JoseSerializerOptions();

        Assert.Equal(1_048_576, options.MaxDecompressedSizeBytes);
    }

    #endregion

    #region MaxSignatures Property Tests

    [Fact]
    public void MaxSignatures_WhenNotSet_IsSixteen()
    {
        var options = new JoseSerializerOptions();

        Assert.Equal(16, options.MaxSignatures);
    }

    #endregion

    #region MaxRecipients Property Tests

    [Fact]
    public void MaxRecipients_WhenNotSet_IsSixteen()
    {
        var options = new JoseSerializerOptions();

        Assert.Equal(16, options.MaxRecipients);
    }

    #endregion

    #region JsonSerializerOptions Property Tests

    [Fact]
    public void JsonSerializerOptions_WhenNotSet_ResolvesFromTheJoseContextAlone()
    {
        var options = new JoseSerializerOptions();

        var resolver = Assert.Single(options.JsonSerializerOptions.TypeInfoResolverChain);
        Assert.IsAssignableFrom<JsonSerializerContext>(resolver);
    }

    [Theory]
    [InlineData(typeof(object))]
    [InlineData(typeof(string))]
    [InlineData(typeof(long))]
    [InlineData(typeof(bool))]
    [InlineData(typeof(HashSet<string>))]
    [InlineData(typeof(List<object>))]
    [InlineData(typeof(Dictionary<string, object>))]
    [InlineData(typeof(IReadOnlyDictionary<string, object>))]
    [InlineData(typeof(JsonElement))]
    [InlineData(typeof(JsonObject))]
    [InlineData(typeof(byte))]
    [InlineData(typeof(sbyte))]
    [InlineData(typeof(short))]
    [InlineData(typeof(ushort))]
    [InlineData(typeof(uint))]
    [InlineData(typeof(float))]
    [InlineData(typeof(HashSet<object>))]
    public void JsonSerializerOptions_WhenNotSet_ResolvesEachJoseType(Type type)
    {
        var options = new JoseSerializerOptions();

        var typeInfo = options.JsonSerializerOptions.GetTypeInfo(type);

        Assert.Equal(type, typeInfo.Type);
    }

    #endregion
}
