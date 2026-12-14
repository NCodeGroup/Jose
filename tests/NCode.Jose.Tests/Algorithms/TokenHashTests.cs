// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.Algorithms;

namespace NCode.Jose.Tests.Algorithms;

public class TokenHashTests : BaseTests
{
    private const int Sha256SizeBytes = 32;

    private static HashFunctionDelegate Sha256 { get; } = SHA256.TryHashData;

    private static string ExpectedHash(string value) =>
        BinaryTextEncoding.EncodeToString(
            SHA256.HashData(SecureEncoding.ASCII.GetBytes(value)).AsSpan(0, 16),
            BinaryTextFormat.Base64UrlStrict
        );

    #region Span Overload Tests

    [Fact]
    public void Compute_WhenBufferSupplied_ReturnsLeftHalfBase64Url()
    {
        const string value = "access-token";
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Compute(Sha256, value, hashBuffer);

        Assert.Equal(ExpectedHash(value), result);
    }

    [Fact]
    public void Compute_WhenBufferIsReused_ReturnsTheRightValueForEachCall()
    {
        const string first = "access-token";
        const string second = "authorization-code";
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var firstResult = TokenHash.Compute(Sha256, first, hashBuffer);
        var secondResult = TokenHash.Compute(Sha256, second, hashBuffer);

        Assert.Equal(ExpectedHash(first), firstResult);
        Assert.Equal(ExpectedHash(second), secondResult);
    }

    [Fact]
    public void Compute_WhenValueIsLongerThanTheStackLimit_ReturnsLeftHalfBase64Url()
    {
        var value = new string('a', 1000);
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Compute(Sha256, value, hashBuffer);

        Assert.Equal(ExpectedHash(value), result);
    }

    [Fact]
    public void Compute_WhenBufferIsEmpty_Throws()
    {
        var hashBuffer = Array.Empty<byte>();

        Assert.Throws<ArgumentException>(() =>
            TokenHash.Compute(Sha256, "access-token", hashBuffer.AsSpan())
        );
    }

    [Fact]
    public void Compute_WhenHashFunctionFails_Throws()
    {
        var hashBuffer = new byte[Sha256SizeBytes];

        Assert.Throws<InvalidOperationException>(() =>
            TokenHash.Compute(FailingHash, "access-token", hashBuffer.AsSpan())
        );
    }

    [Fact]
    public void Compute_WhenHashFunctionWritesTheWrongSize_Throws()
    {
        var hashBuffer = new byte[Sha256SizeBytes];

        Assert.Throws<InvalidOperationException>(() =>
            TokenHash.Compute(WrongSizeHash, "access-token", hashBuffer.AsSpan())
        );
    }

    [Fact]
    public void Compute_WhenSpanIsNotAscii_Throws()
    {
        var hashBuffer = new byte[Sha256SizeBytes];

        Assert.Throws<ArgumentException>(() =>
            TokenHash.Compute(Sha256, "tökén", hashBuffer.AsSpan())
        );
    }

    [Fact]
    public void Verify_WhenBufferSupplied_ReturnsTrueForTheMatchingHash()
    {
        const string value = "access-token";
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Verify(Sha256, value, ExpectedHash(value), hashBuffer);

        Assert.True(result);
    }

    [Fact]
    public void Verify_WhenBufferSupplied_ReturnsFalseForTheHashOfAnotherValue()
    {
        const string value = "access-token";
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Verify(Sha256, value, ExpectedHash("other"), hashBuffer);

        Assert.False(result);
    }

    [Fact]
    public void Verify_WhenTokenHashHasTheWrongLength_ReturnsFalse()
    {
        const string value = "access-token";
        var tokenHash = ExpectedHash(value)[..^1];
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Verify(Sha256, value, tokenHash, hashBuffer);

        Assert.False(result);
    }

    [Fact]
    public void Verify_WhenValueIsNotAscii_ReturnsFalse()
    {
        const string value = "tökén";
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Verify(Sha256, value, ExpectedHash("access-token"), hashBuffer);

        Assert.False(result);
    }

    [Fact]
    public void Verify_WhenTokenHashIsNotAsciiButHasTheRightLength_ReturnsFalse()
    {
        const string value = "access-token";
        var tokenHash = 'é' + ExpectedHash(value)[1..];
        Span<byte> hashBuffer = stackalloc byte[Sha256SizeBytes];

        var result = TokenHash.Verify(Sha256, value, tokenHash, hashBuffer);

        Assert.False(result);
    }

    // The encoded hash of a 384-byte hash is 256 characters, the last length the stack of Verify holds, and that of a
    // 386-byte hash is 258, the first its buffer is rented for: no length between them is a base64url length. This
    // test pins those lengths, which the two Verify tests below rely on.
    [Theory]
    [InlineData(384, 256)]
    [InlineData(386, 258)]
    public void Compute_WhenTheHashIsAtOrPastTheStackLimitOfVerify_ReturnsTheEncodedLength(
        int hashSizeBytes,
        int encodedLength
    )
    {
        var hashBuffer = new byte[hashSizeBytes];

        var tokenHash = TokenHash.Compute(RepeatedSha256, "access-token", hashBuffer);

        Assert.Equal(encodedLength, tokenHash.Length);
    }

    [Theory]
    [InlineData(384)]
    [InlineData(386)]
    public void Verify_WhenTheEncodedHashIsAtOrPastTheStackLimit_ReturnsTrueForTheMatchingHash(
        int hashSizeBytes
    )
    {
        const string value = "access-token";
        var hashBuffer = new byte[hashSizeBytes];
        var tokenHash = TokenHash.Compute(RepeatedSha256, value, hashBuffer);

        var result = TokenHash.Verify(RepeatedSha256, value, tokenHash, hashBuffer);

        Assert.True(result);
    }

    [Theory]
    [InlineData(384)]
    [InlineData(386)]
    public void Verify_WhenTheEncodedHashIsAtOrPastTheStackLimit_ReturnsFalseForAHashThatDiffersInItsLastCharacter(
        int hashSizeBytes
    )
    {
        const string value = "access-token";
        var hashBuffer = new byte[hashSizeBytes];
        var tokenHash = TokenHash.Compute(RepeatedSha256, value, hashBuffer);
        var lastDiffers = tokenHash[..^1] + (tokenHash[^1] == 'A' ? 'B' : 'A');

        var result = TokenHash.Verify(RepeatedSha256, value, lastDiffers, hashBuffer);

        Assert.False(result);
    }

    [Fact]
    public void Verify_WhenHashFunctionIsNull_Throws()
    {
        var hashBuffer = new byte[Sha256SizeBytes];

        var exception = Assert.Throws<ArgumentNullException>(() =>
            TokenHash.Verify(null!, "access-token", "token-hash", hashBuffer.AsSpan())
        );

        Assert.Equal("hashFunction", exception.ParamName);
    }

    [Fact]
    public void Compute_WhenHashFunctionIsNull_Throws()
    {
        var hashBuffer = new byte[Sha256SizeBytes];

        var exception = Assert.Throws<ArgumentNullException>(() =>
            TokenHash.Compute(null!, "access-token", hashBuffer.AsSpan())
        );

        Assert.Equal("hashFunction", exception.ParamName);
    }

    /// <summary>
    /// A hash function of any output size, for a hash buffer larger than any registered algorithm's: it fills the
    /// destination with the SHA-256 hash of the source, repeated.
    /// </summary>
    /// <param name="source">The bytes to hash.</param>
    /// <param name="destination">The buffer that receives the hash, of any length.</param>
    /// <param name="bytesWritten">The number of bytes written, the length of <paramref name="destination"/>.</param>
    /// <returns><see langword="true"/>, always.</returns>
    private static bool RepeatedSha256(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        Span<byte> digest = stackalloc byte[Sha256SizeBytes];
        SHA256.HashData(source, digest);
        for (var offset = 0; offset < destination.Length; offset += Sha256SizeBytes)
        {
            var count = Math.Min(Sha256SizeBytes, destination.Length - offset);
            digest[..count].CopyTo(destination[offset..]);
        }

        bytesWritten = destination.Length;
        return true;
    }

    private static bool FailingHash(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        bytesWritten = 0;
        return false;
    }

    private static bool WrongSizeHash(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        bytesWritten = destination.Length - 1;
        return true;
    }

    #endregion
}
