// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Buffers;
using NCode.Jose.Discovery.StatusLists;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.Tests.StatusLists;

/// <summary>
/// Provides unit tests for the <see cref="StatusListCacheHints"/> struct.
/// </summary>
public class StatusListCacheHintsTests
{
    /// <summary>
    /// The subject of the tokens the tests read.
    /// </summary>
    private const string Uri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// Writes the claims set of a CWT status list token with a subject, an exp and a ttl.
    /// </summary>
    /// <param name="writer">The writer of the claims map.</param>
    private static void WriteClaims(CborWriter writer)
    {
        writer.WriteStartMap(3);
        writer.WriteInt64(2);
        writer.WriteTextString(Uri);
        writer.WriteInt64(4);
        writer.WriteInt64(1900000000);
        writer.WriteInt64(65534);
        writer.WriteInt64(300);
        writer.WriteEndMap();
    }

    /// <summary>
    /// Parses a comma-separated list of CBOR tags.
    /// </summary>
    /// <param name="tags">The tags, comma-separated, or an empty string for none.</param>
    /// <returns>The tags.</returns>
    private static ulong[] ParseTags(string tags) =>
        tags.Length == 0 ? [] : [.. tags.Split(',').Select(ulong.Parse)];

    #region TryRead Tests

    [Fact]
    public void TryRead_WhenTheJwtHasExpAndTtl_ReadsBoth()
    {
        var token = StatusListTestTokens.Jwt("""{"exp":1900000000,"ttl":300}""");

        var read = StatusListCacheHints.TryRead(token, StatusListToken.JwtMediaType, out var hints);

        Assert.True(read);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1900000000), hints.ExpiresAt);
        Assert.Equal(TimeSpan.FromSeconds(300), hints.TimeToLive);
    }

    [Fact]
    public void TryRead_WhenTheJwtHasNeitherClaim_ReadsNulls()
    {
        var token = StatusListTestTokens.Jwt("""{"sub":"x"}""");

        var read = StatusListCacheHints.TryRead(token, StatusListToken.JwtMediaType, out var hints);

        Assert.True(read);
        Assert.Null(hints.ExpiresAt);
        Assert.Null(hints.TimeToLive);
    }

    [Theory]
    [InlineData("""{"ttl":0}""")]
    [InlineData("""{"ttl":"300"}""")]
    [InlineData("""{"exp":1.5}""")]
    [InlineData("[1,2]")]
    [InlineData("not json")]
    public void TryRead_WhenTheJwtPayloadIsMalformed_ReadsNothing(string payloadJson)
    {
        var token = StatusListTestTokens.Jwt(payloadJson);

        var read = StatusListCacheHints.TryRead(token, StatusListToken.JwtMediaType, out _);

        Assert.False(read);
    }

    // Each payload escapes a UTF-16 surrogate that is not half of a pair, in a member's name or in a string.
    [Theory]
    [InlineData("""{"\ud800":1}""")]
    [InlineData("""{"exp":1900000000,"sub":"\udc00"}""")]
    [InlineData("""{"sub":"\ud83d","ttl":300}""")]
    public void TryRead_WhenTheJwtPayloadEscapesAnUnpairedSurrogate_ReadsNothing(string payloadJson)
    {
        var token = StatusListTestTokens.Jwt(payloadJson);

        var read = StatusListCacheHints.TryRead(token, StatusListToken.JwtMediaType, out _);

        Assert.False(read);
    }

    // "eyJzdWIiOiL_In0" is the base64url of {"sub":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
    [Fact]
    public void TryRead_WhenTheJwtPayloadIsNotUtf8_ReadsNothing()
    {
        var token = SecureEncoding.UTF8.GetBytes("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiL_In0.c2ln");

        var read = StatusListCacheHints.TryRead(token, StatusListToken.JwtMediaType, out _);

        Assert.False(read);
    }

    [Theory]
    [InlineData("no-dots")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d.e")]
    [InlineData("a.!!!.c")]
    public void TryRead_WhenTheJwtIsNotThreeParts_ReadsNothing(string compact)
    {
        var token = SecureEncoding.UTF8.GetBytes(compact);

        var read = StatusListCacheHints.TryRead(token, StatusListToken.JwtMediaType, out _);

        Assert.False(read);
    }

    [Theory]
    [InlineData("61,18")]
    [InlineData("18")]
    [InlineData("17")]
    [InlineData("")]
    public void TryRead_WhenTheCwtHasExpAndTtl_ReadsBoth(string tags)
    {
        var token = StatusListTestTokens.Cwt(WriteClaims, ParseTags(tags));

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out var hints);

        Assert.True(read);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1900000000), hints.ExpiresAt);
        Assert.Equal(TimeSpan.FromSeconds(300), hints.TimeToLive);
    }

    [Fact]
    public void TryRead_WhenTheCwtExpIsFractional_ReadsItsMilliseconds()
    {
        var token = StatusListTestTokens.Cwt(writer =>
        {
            writer.WriteStartMap(1);
            writer.WriteInt64(4);
            writer.WriteDouble(1900000000.75);
            writer.WriteEndMap();
        });

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out var hints);

        Assert.True(read);
        Assert.Equal(750, hints.ExpiresAt?.Millisecond);
    }

    [Fact]
    public void TryRead_WhenTheCwtHasAnotherMessageTag_ReadsNothing()
    {
        var token = StatusListTestTokens.Cwt(WriteClaims, 61, 16);

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out _);

        Assert.False(read);
    }

    [Fact]
    public void TryRead_WhenTheCwtTtlIsText_ReadsNothing()
    {
        var token = StatusListTestTokens.Cwt(writer =>
        {
            writer.WriteStartMap(1);
            writer.WriteInt64(65534);
            writer.WriteTextString("300");
            writer.WriteEndMap();
        });

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out _);

        Assert.False(read);
    }

    [Fact]
    public void TryRead_WhenTheCwtIsNotCbor_ReadsNothing()
    {
        byte[] token = [0xFF, 0x00, 0x01];

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out _);

        Assert.False(read);
    }

    [Fact]
    public void TryRead_WhenTheCwtHasBytesAfterTheMessage_ReadsNothing()
    {
        var message = StatusListTestTokens.Cwt(WriteClaims, 61, 18);
        byte[] token = [.. message, 0x00];

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out _);

        Assert.False(read);
    }

    [Fact]
    public void TryRead_WhenTheCwtClaimsRepeatAKey_ReadsNothing()
    {
        var token = StatusListTestTokens.Cwt(static writer =>
        {
            writer.WriteStartMap(2);
            writer.WriteInt64(4);
            writer.WriteInt64(1900000000);
            writer.WriteInt64(4);
            writer.WriteInt64(1900000001);
            writer.WriteEndMap();
        });

        var read = StatusListCacheHints.TryRead(token, StatusListToken.CwtMediaType, out _);

        Assert.False(read);
    }

    #endregion
}
