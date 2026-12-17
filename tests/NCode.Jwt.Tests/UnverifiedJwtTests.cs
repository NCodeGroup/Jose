// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;

namespace NCode.Jwt.Tests;

public class UnverifiedJwtTests
{
    private static string Encode(string json) =>
        BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(json),
            BinaryTextFormat.Base64UrlStrict
        );

    private static string Compact(string payloadJson) =>
        $"{Encode("{\"alg\":\"none\"}")}.{Encode(payloadJson)}.sig";

    [Fact]
    public void TryReadIssuer_WhenThePayloadHasAnIssuer_ReturnsIt()
    {
        var result = UnverifiedJwt.TryReadIssuer(Compact("{\"iss\":\"cell-a\"}"), out var issuer);

        Assert.True(result);
        Assert.Equal("cell-a", issuer);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("a.!!!.c")]
    public void TryReadIssuer_WhenTheShapeIsWrong_ReturnsFalse(string? token)
    {
        var result = UnverifiedJwt.TryReadIssuer(token, out var issuer);

        Assert.False(result);
        Assert.Null(issuer);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"iss\":\"\"}")]
    [InlineData("{\"iss\":5}")]
    [InlineData("[]")]
    [InlineData("not json")]
    public void TryReadIssuer_WhenThePayloadHasNoUsableIssuer_ReturnsFalse(string payload)
    {
        var result = UnverifiedJwt.TryReadIssuer(Compact(payload), out var issuer);

        Assert.False(result);
        Assert.Null(issuer);
    }

    private static string CompactWithHeader(string headerJson) =>
        $"{Encode(headerJson)}.{Encode("{}")}.sig";

    [Fact]
    public void TryReadKeyId_WhenTheHeaderHasAKeyId_ReturnsIt()
    {
        var result = UnverifiedJwt.TryReadKeyId(
            CompactWithHeader("{\"alg\":\"ES256\",\"kid\":\"key-1\"}"),
            out var keyId
        );

        Assert.True(result);
        Assert.Equal("key-1", keyId);
    }

    [Theory]
    [InlineData("{\"alg\":\"ES256\"}")]
    [InlineData("{\"kid\":1}")]
    [InlineData("{\"kid\":\"\"}")]
    [InlineData("[]")]
    public void TryReadKeyId_WhenTheHeaderHasNoStringKeyId_ReturnsFalse(string headerJson)
    {
        var result = UnverifiedJwt.TryReadKeyId(CompactWithHeader(headerJson), out var keyId);

        Assert.False(result);
        Assert.Null(keyId);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("!!!.b.c")]
    public void TryReadKeyId_WhenTheShapeIsWrong_ReturnsFalse(string? token)
    {
        var result = UnverifiedJwt.TryReadKeyId(token, out var keyId);

        Assert.False(result);
        Assert.Null(keyId);
    }

    // "eyJpc3MiOiL_In0" is the base64url of {"iss":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
    [Fact]
    public void TryReadIssuer_WhenTheIssuerIsNotUtf8_ReturnsFalse()
    {
        var result = UnverifiedJwt.TryReadIssuer(
            "eyJhbGciOiJub25lIn0.eyJpc3MiOiL_In0.sig",
            out var issuer
        );

        Assert.False(result);
        Assert.Null(issuer);
    }

    // "eyJraWQiOiL_In0" is the base64url of {"kid":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
    [Fact]
    public void TryReadKeyId_WhenTheKeyIdIsNotUtf8_ReturnsFalse()
    {
        var result = UnverifiedJwt.TryReadKeyId("eyJraWQiOiL_In0.e30.sig", out var keyId);

        Assert.False(result);
        Assert.Null(keyId);
    }

    // "eyJpc3MiOiJcdWQ4MDAifQ" is the base64url of {"iss":"\ud800"}, whose surrogate is not half of a pair.
    [Fact]
    public void TryReadIssuer_WhenTheIssuerEscapesAnUnpairedSurrogate_ReturnsFalse()
    {
        var result = UnverifiedJwt.TryReadIssuer(
            "eyJhbGciOiJub25lIn0.eyJpc3MiOiJcdWQ4MDAifQ.sig",
            out var issuer
        );

        Assert.False(result);
        Assert.Null(issuer);
    }

    // "eyJcdWRjMDAiOjEsImtpZCI6ImsifQ" is the base64url of {"\udc00":1,"kid":"k"}, whose member name escapes a
    // surrogate that is not half of a pair.
    [Fact]
    public void TryReadKeyId_WhenAMemberNameEscapesAnUnpairedSurrogate_ReturnsFalse()
    {
        var result = UnverifiedJwt.TryReadKeyId(
            "eyJcdWRjMDAiOjEsImtpZCI6ImsifQ.e30.sig",
            out var keyId
        );

        Assert.False(result);
        Assert.Null(keyId);
    }
}
