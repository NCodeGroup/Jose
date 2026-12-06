// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Jwk;

namespace NCode.Jose.Tests.Extensions;

public class HashAlgorithmNameExtensionsTests
{
    public static IEnumerable<object?[]> GetHashSizeBitsTestData()
    {
        yield return [HashAlgorithmName.MD5, null];
        yield return [HashAlgorithmName.SHA1, 160];
        yield return [HashAlgorithmName.SHA256, 256];
        yield return [HashAlgorithmName.SHA384, 384];
        yield return [HashAlgorithmName.SHA512, 512];
    }

    [Theory]
    [MemberData(nameof(GetHashSizeBitsTestData))]
    public void GetHashSizeBits_WithVariousAlgorithms_ReturnsOrThrows(
        HashAlgorithmName hashAlgorithmName,
        int? expected
    )
    {
        if (expected.HasValue)
        {
            var actual = hashAlgorithmName.GetHashSizeBits();
            Assert.Equal(expected.Value, actual);
        }
        else
        {
            var exception = Assert.Throws<ArgumentException>(() =>
                hashAlgorithmName.GetHashSizeBits()
            );

            Assert.Equal(
                $"The {hashAlgorithmName} hash algorithm is not supported. (Parameter 'hashAlgorithmName')",
                exception.Message
            );
        }
    }

    [Fact]
    public void GetHashSizeBits_WithSha3WhenThePlatformSupportsIt_ReturnsItsSize()
    {
        // A no-op where the running OS provides no SHA-3, as the ML-DSA integration tests are.
        if (!SHA3_256.IsSupported)
            return;

        Assert.Equal(256, HashAlgorithmName.SHA3_256.GetHashSizeBits());
    }

    [Fact]
    public void GetHashSizeBits_WithAnUnknownAlgorithm_Throws()
    {
        var hashAlgorithmName = new HashAlgorithmName("NOT-A-HASH");

        var exception = Assert.Throws<ArgumentException>(() => hashAlgorithmName.GetHashSizeBits());

        Assert.Equal(
            $"The {hashAlgorithmName} hash algorithm is not supported. (Parameter 'hashAlgorithmName')",
            exception.Message
        );
    }

    [Theory]
    [InlineData("MD5")]
    [InlineData("md5")]
    [InlineData("")]
    [InlineData("NOT-A-HASH")]
    public void GetHashSizeBits_WhenHashIsRefused_ThrowsAsAJsonWebKeyThumbprintDoes(
        string algorithm
    )
    {
        // JsonWebKey keeps its own copy of the refusal (ADR-1571), so both copies must refuse alike.
        var hashAlgorithmName = new HashAlgorithmName(algorithm);
        var jwk = JsonWebKey.Parse("""{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}""");

        var expected = Assert.Throws<ArgumentException>(() => hashAlgorithmName.GetHashSizeBits());
        var actual = Assert.Throws<ArgumentException>(() =>
            jwk.ComputeThumbprint(hashAlgorithmName)
        );

        Assert.Equal(expected.ParamName, actual.ParamName);
        Assert.Equal(expected.Message, actual.Message);
        Assert.Equal(expected.InnerException?.GetType(), actual.InnerException?.GetType());
    }

    public static IEnumerable<object[]> GetHashFunctionTestData()
    {
        yield return [HashAlgorithmName.SHA1];
        yield return [HashAlgorithmName.SHA256];
        yield return [HashAlgorithmName.SHA384];
        yield return [HashAlgorithmName.SHA512];
    }

    [Theory]
    [MemberData(nameof(GetHashFunctionTestData))]
    public void GetHashFunction_WithASupportedAlgorithm_HashesLikeTheFramework(
        HashAlgorithmName hashAlgorithmName
    )
    {
        var source = "hash me"u8.ToArray();
        var destination = new byte[hashAlgorithmName.GetHashSizeBits() / 8];

        var hashed = hashAlgorithmName.GetHashFunction()(source, destination, out var bytesWritten);

        Assert.True(hashed);
        Assert.Equal(destination.Length, bytesWritten);
        Assert.Equal(CryptographicOperations.HashData(hashAlgorithmName, source), destination);
    }

    [Fact]
    public void GetHashFunction_WithSha3WhenThePlatformSupportsIt_HashesLikeTheFramework()
    {
        // A no-op where the running OS provides no SHA-3, as the ML-DSA integration tests are.
        if (!SHA3_256.IsSupported)
            return;

        var source = "hash me"u8.ToArray();
        var destination = new byte[32];

        var hashed = HashAlgorithmName.SHA3_256.GetHashFunction()(
            source,
            destination,
            out var bytesWritten
        );

        Assert.True(hashed);
        Assert.Equal(32, bytesWritten);
        Assert.Equal(SHA3_256.HashData(source), destination);
    }

    [Fact]
    public void GetHashFunction_WithMd5_Throws()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            HashAlgorithmName.MD5.GetHashFunction()
        );

        Assert.Equal(
            $"The {HashAlgorithmName.MD5} hash algorithm is not supported. (Parameter 'hashAlgorithmName')",
            exception.Message
        );
    }
}
