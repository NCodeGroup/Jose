// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;

namespace NCode.Jose.Json.Tests;

public class JsonElementsWellFormedTests
{
    // Encodes the text's UTF-8 bytes as base64url, as a compact JWS segment holds them.
    private static string ToBase64Url(byte[] bytes) =>
        BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.Base64UrlStrict);

    #region IsWellFormed Tests

    [Fact]
    public void IsWellFormed_WhenTextIsValidUtf8_ReturnsTrue()
    {
        var bytes = SecureEncoding.UTF8.GetBytes("""{"a":"\ud83d\ude00"}""");

        Assert.True(JsonElements.IsWellFormed(bytes));
    }

    [Fact]
    public void IsWellFormed_WhenTextIsNotValidUtf8_ReturnsFalse()
    {
        byte[] bytes = [(byte)'{', (byte)'"', 0xFF, (byte)'"', (byte)':', (byte)'1', (byte)'}'];

        Assert.False(JsonElements.IsWellFormed(bytes));
    }

    [Fact]
    public void IsWellFormed_WhenTextEscapesAnUnpairedSurrogate_ReturnsFalse()
    {
        var bytes = SecureEncoding.UTF8.GetBytes("""{"a":"\ud800"}""");

        Assert.False(JsonElements.IsWellFormed(bytes));
    }

    #endregion

    #region TryParseBase64UrlJson Tests

    [Fact]
    public void TryParseBase64UrlJson_WhenTextDecodesToAnObject_ReturnsTheObject()
    {
        var text = ToBase64Url(SecureEncoding.UTF8.GetBytes("""{"a":"b"}"""));

        Assert.True(JsonElements.TryParseBase64UrlJson(text.AsSpan(), out var value));
        Assert.Equal("b", value.GetProperty("a").GetString());
    }

    [Fact]
    public void TryParseBase64UrlJson_WhenTextDecodesToAnArray_ReturnsTheArray()
    {
        var text = ToBase64Url(SecureEncoding.UTF8.GetBytes("""["s","n","v"]"""));

        Assert.True(JsonElements.TryParseBase64UrlJson(text.AsSpan(), out var value));
        Assert.Equal(JsonValueKind.Array, value.ValueKind);
    }

    [Fact]
    public void TryParseBase64UrlJson_WhenUtf8TextDecodesToAnObject_ReturnsTheObject()
    {
        var text = ToBase64Url(SecureEncoding.UTF8.GetBytes("""{"a":"b"}"""));
        var utf8 = SecureEncoding.UTF8.GetBytes(text);

        Assert.True(JsonElements.TryParseBase64UrlJson(utf8.AsSpan(), out var value));
        Assert.Equal("b", value.GetProperty("a").GetString());
    }

    [Theory]
    [InlineData("eyJhIjoiYiJ9=")]
    [InlineData("eyJhIjoiYiJ9!")]
    [InlineData("eyJhIjoiYiJ")]
    public void TryParseBase64UrlJson_WhenTextIsNotBase64Url_ReturnsFalse(string text)
    {
        var utf8 = SecureEncoding.UTF8.GetBytes(text);

        Assert.False(JsonElements.TryParseBase64UrlJson(text.AsSpan(), out var value));
        Assert.Equal(JsonValueKind.Undefined, value.ValueKind);
        Assert.False(JsonElements.TryParseBase64UrlJson(utf8.AsSpan(), out _));
    }

    [Fact]
    public void TryParseBase64UrlJson_WhenDecodedBytesAreNotValidUtf8_ReturnsFalse()
    {
        byte[] bytes = [(byte)'{', (byte)'"', 0xFF, (byte)'"', (byte)':', (byte)'1', (byte)'}'];
        var text = ToBase64Url(bytes);
        var utf8 = SecureEncoding.UTF8.GetBytes(text);

        Assert.False(JsonElements.TryParseBase64UrlJson(text.AsSpan(), out _));
        Assert.False(JsonElements.TryParseBase64UrlJson(utf8.AsSpan(), out _));
    }

    [Fact]
    public void TryParseBase64UrlJson_WhenDecodedTextEscapesAnUnpairedSurrogate_ReturnsFalse()
    {
        var text = ToBase64Url(SecureEncoding.UTF8.GetBytes("""{"a":"\ud800"}"""));
        var utf8 = SecureEncoding.UTF8.GetBytes(text);

        Assert.False(JsonElements.TryParseBase64UrlJson(text.AsSpan(), out _));
        Assert.False(JsonElements.TryParseBase64UrlJson(utf8.AsSpan(), out _));
    }

    [Fact]
    public void TryParseBase64UrlJson_WhenDecodedTextIsNotJson_ReturnsFalse()
    {
        var text = ToBase64Url(SecureEncoding.UTF8.GetBytes("{not json"));
        var utf8 = SecureEncoding.UTF8.GetBytes(text);

        Assert.False(JsonElements.TryParseBase64UrlJson(text.AsSpan(), out _));
        Assert.False(JsonElements.TryParseBase64UrlJson(utf8.AsSpan(), out _));
    }

    #endregion
}
