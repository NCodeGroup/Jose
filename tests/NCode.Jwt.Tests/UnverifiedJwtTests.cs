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

    [Fact]
    public void TryReadSubject_WhenThePayloadHasASubject_ReturnsIt()
    {
        var result = UnverifiedJwt.TryReadSubject(Compact("{\"sub\":\"user-1\"}"), out var subject);

        Assert.True(result);
        Assert.Equal("user-1", subject);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"sub\":1}")]
    [InlineData("{\"sub\":\"\"}")]
    [InlineData("[]")]
    public void TryReadSubject_WhenThePayloadHasNoUsableSubject_ReturnsFalse(string payload)
    {
        var result = UnverifiedJwt.TryReadSubject(Compact(payload), out var subject);

        Assert.False(result);
        Assert.Null(subject);
    }

    [Fact]
    public void TryReadClaim_WhenThePayloadHasTheClaim_ReturnsIt()
    {
        var result = UnverifiedJwt.TryReadClaim(
            Compact("{\"client_id\":\"client-1\"}"),
            "client_id",
            out var value
        );

        Assert.True(result);
        Assert.Equal("client-1", value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("a.b.c.d.e")]
    [InlineData("a.!!!.c")]
    public void TryReadClaim_WhenTheShapeIsWrong_ReturnsFalse(string? token)
    {
        var result = UnverifiedJwt.TryReadClaim(token, "sub", out var value);

        Assert.False(result);
        Assert.Null(value);
    }

    [Fact]
    public void TryReadClaim_WhenTheClaimEscapesAnUnpairedSurrogate_ReturnsFalse()
    {
        var token = Compact("{\"sub\":\"\\uD800\"}");

        var result = UnverifiedJwt.TryReadClaim(token, "sub", out var value);

        Assert.False(result);
        Assert.Null(value);
    }

    [Fact]
    public void TryReadClaim_WhenTheClaimNameIsNull_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            UnverifiedJwt.TryReadClaim(Compact("{}"), null!, out _)
        );

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void TryReadAlgorithm_WhenTheHeaderHasAnAlgorithm_ReturnsIt()
    {
        var result = UnverifiedJwt.TryReadAlgorithm(
            CompactWithHeader("{\"alg\":\"ES256\"}"),
            out var algorithm
        );

        Assert.True(result);
        Assert.Equal("ES256", algorithm);
    }

    [Fact]
    public void TryReadAlgorithm_WhenTheTokenIsACompactJwe_ReadsItsHeader()
    {
        var token = $"{Encode("{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}")}.key.iv.ciphertext.tag";

        var result = UnverifiedJwt.TryReadAlgorithm(token, out var algorithm);

        Assert.True(result);
        Assert.Equal("RSA-OAEP", algorithm);
    }

    [Theory]
    [InlineData("{\"kid\":\"key-1\"}")]
    [InlineData("{\"alg\":1}")]
    [InlineData("{\"alg\":\"\"}")]
    [InlineData("[]")]
    public void TryReadAlgorithm_WhenTheHeaderHasNoStringAlgorithm_ReturnsFalse(string headerJson)
    {
        var result = UnverifiedJwt.TryReadAlgorithm(
            CompactWithHeader(headerJson),
            out var algorithm
        );

        Assert.False(result);
        Assert.Null(algorithm);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("a.b.c.d.e.f")]
    [InlineData("!!!.b.c")]
    public void TryReadAlgorithm_WhenTheShapeIsWrong_ReturnsFalse(string? token)
    {
        var result = UnverifiedJwt.TryReadAlgorithm(token, out var algorithm);

        Assert.False(result);
        Assert.Null(algorithm);
    }

    [Fact]
    public void TryReadHeaderParameter_WhenTheJweHeaderHasTheParameter_ReturnsIt()
    {
        var token = $"{Encode("{\"alg\":\"dir\",\"enc\":\"A256GCM\"}")}.key.iv.ciphertext.tag";

        var result = UnverifiedJwt.TryReadHeaderParameter(token, "enc", out var value);

        Assert.True(result);
        Assert.Equal("A256GCM", value);
    }

    [Fact]
    public void TryReadHeaderParameter_WhenTheHeaderIsNotUtf8_ReturnsFalse()
    {
        // "eyJlbmMiOiL_In0" is the base64url of {"enc":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
        var result = UnverifiedJwt.TryReadHeaderParameter(
            "eyJlbmMiOiL_In0.e30.sig",
            "enc",
            out var value
        );

        Assert.False(result);
        Assert.Null(value);
    }

    [Fact]
    public void TryReadKeyId_WhenTheTokenIsACompactJwe_ReadsItsHeader()
    {
        var token = $"{Encode("{\"alg\":\"dir\",\"kid\":\"key-1\"}")}.key.iv.ciphertext.tag";

        var result = UnverifiedJwt.TryReadKeyId(token, out var keyId);

        Assert.True(result);
        Assert.Equal("key-1", keyId);
    }

    [Fact]
    public void TryReadHeaderParameter_WhenTheParameterNameIsNull_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            UnverifiedJwt.TryReadHeaderParameter(CompactWithHeader("{}"), null!, out _)
        );

        Assert.Equal("parameterName", exception.ParamName);
    }
}
