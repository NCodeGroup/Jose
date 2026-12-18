// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.Signature;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Algorithms.Signature;

public class RsaSignatureAlgorithmTests : BaseTests
{
    [Fact]
    public void Name_ReturnsName()
    {
        const string algorithmName = nameof(algorithmName);

        var algorithm = new RsaSignatureAlgorithm(algorithmName, default, null!);
        Assert.Equal(algorithmName, algorithm.Name);
    }

    [Fact]
    public void KeyType_ReturnsRsaSecretKey()
    {
        const string algorithmName = nameof(algorithmName);

        var algorithm = new RsaSignatureAlgorithm(algorithmName, default, null!);
        Assert.Equal(typeof(RsaSecretKey), Assert.Single(algorithm.KeyTypes).KeyClrType);
    }

    [Fact]
    public void KeyBitSizes_ReturnsExpected()
    {
        const string algorithmName = nameof(algorithmName);

        var algorithm = new RsaSignatureAlgorithm(algorithmName, default, null!);
        var result = Assert.Single(Assert.Single(algorithm.KeyTypes).KeyBitSizes);
        Assert.Equal(2048, result.MinSize);
        Assert.Equal(16384, result.MaxSize);
        Assert.Equal(64, result.SkipSize);
    }

    [Fact]
    public void GetTokenHashFunction_ReturnsHashOfHashAlgorithmName()
    {
        const string algorithmName = nameof(algorithmName);

        var algorithm = new RsaSignatureAlgorithm(
            algorithmName,
            HashAlgorithmName.SHA384,
            RSASignaturePadding.Pss
        );

        var hashFunction = algorithm.GetTokenHashFunction(null!, out var hashSizeBytes);
        Assert.Equal(48, hashSizeBytes);

        var destination = new byte[hashSizeBytes];
        var result = hashFunction("abc"u8, destination, out var written);
        Assert.True(result);
        Assert.Equal(hashSizeBytes, written);
        Assert.Equal(SHA384.HashData("abc"u8), destination);
    }

    public static IEnumerable<object[]> GetSignatureSizeBitsTestData()
    {
        var keyBitSizes = new[] { 2048, 2048 + 8, 4096, 4096 + 16 };

        foreach (var keyBitSize in keyBitSizes)
        {
            yield return [keyBitSize];
        }
    }

    [Theory]
    [MemberData(nameof(GetSignatureSizeBitsTestData))]
    public void GetSignatureSizeBytes_WhenGivenKeySize_ReturnsExpected(int keySizeBits)
    {
        const string algorithmName = nameof(algorithmName);

        var expected = (keySizeBits + 7) >> 3;
        var algorithm = new RsaSignatureAlgorithm(algorithmName, default, null!);
        var result = algorithm.GetSignatureSizeBytes(keySizeBits);
        Assert.Equal(expected, result);
    }

    public static IEnumerable<object[]> GetRoundTripTestData()
    {
        var keyBitSizes = new[] { 2048, 2048 + 64, 3072, 3072 + 128, 4096, 4096 + 192 };
        var hashes = new[]
        {
            HashAlgorithmName.SHA256,
            HashAlgorithmName.SHA384,
            HashAlgorithmName.SHA512,
        };
        var paddings = new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss };

        foreach (var keyBitSize in keyBitSizes)
        foreach (var hash in hashes)
        foreach (var padding in paddings)
        {
            yield return [keyBitSize, hash, padding];
        }
    }

    [Theory]
    [MemberData(nameof(GetRoundTripTestData))]
    public void RoundTrip_SignsAndVerifies(
        int keySizeBits,
        HashAlgorithmName hashAlgorithmName,
        RSASignaturePadding padding
    )
    {
        const string keyId = nameof(keyId);
        const string algorithmName = nameof(algorithmName);

        var metadata = new KeyMetadata { KeyId = keyId };
        using var key = RSA.Create(keySizeBits);
        var secretKey = SecretKeyFactory.CreateRsa(metadata, key);

        var algorithm = new RsaSignatureAlgorithm(algorithmName, hashAlgorithmName, padding);

        var dataSizeBytes = Random.Shared.Next(128, 1024);
        var signatureSizeBytes = algorithm.GetSignatureSizeBytes(keySizeBits);

        Span<byte> inputData = stackalloc byte[dataSizeBytes];
        Span<byte> signature = stackalloc byte[signatureSizeBytes];

        RandomNumberGenerator.Fill(inputData);

        var signResult = algorithm.TrySign(
            secretKey,
            inputData,
            signature,
            out var signBytesWritten
        );
        Assert.True(signResult);
        Assert.Equal(signatureSizeBytes, signBytesWritten);

        var verifyResult = algorithm.Verify(secretKey, inputData, signature);
        Assert.True(verifyResult);

        var controlAlgorithm = GetControlAlgorithm(hashAlgorithmName, padding);
        var controlHash = controlAlgorithm.Sign(inputData.ToArray(), key);
        Assert.Equal(signatureSizeBytes, controlHash.Length);

        var verifyHashFromControl = algorithm.Verify(secretKey, inputData, controlHash);
        Assert.True(verifyHashFromControl);

        var verifyHashUsingControl = controlAlgorithm.Verify(
            signature.ToArray(),
            inputData.ToArray(),
            key
        );
        Assert.True(verifyHashUsingControl);
    }

    [Fact]
    public void Verify_WhenGivenKey_VerifiesThroughKey()
    {
        using var source = RSA.Create(2048);
        var secretKey = new RecordingRsaSecretKey(source);
        var algorithm = new RsaSignatureAlgorithm(
            "RS256",
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        var data = new byte[16];
        var signature = source.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var result = algorithm.Verify(secretKey, data, signature);

        Assert.True(result);
        Assert.Equal(1, secretKey.VerifyDataCalls);
    }

    private static IJwsAlgorithm GetControlAlgorithm(
        HashAlgorithmName hashAlgorithmName,
        RSASignaturePadding padding
    )
    {
        var hashSizeBits = hashAlgorithmName.GetHashSizeBits();
        if (padding == RSASignaturePadding.Pkcs1)
            return new RsaUsingSha($"SHA{hashSizeBits}");
        if (padding == RSASignaturePadding.Pss)
            return new RsaPssUsingSha((hashSizeBits + 7) >> 3);
        throw new InvalidOperationException();
    }

    /// <summary>
    /// An RSA key that holds only its public half, verifies through the <see cref="RSA"/> it wraps, counts each
    /// verification and refuses an export, so a verification that exports the key fails.
    /// </summary>
    /// <param name="rsa">The key that verifies each signature.</param>
    private sealed class RecordingRsaSecretKey(RSA rsa)
        : RsaSecretKey(new KeyMetadata { KeyId = "keyId" }, rsa.KeySize, certificateRawData: null)
    {
        /// <summary>
        /// Gets or sets how many times the key verified a signature.
        /// </summary>
        public int VerifyDataCalls { get; set; }

        /// <inheritdoc />
        public override bool HasPrivateKey => false;

        /// <inheritdoc />
        public override RSA ExportRSA() =>
            throw new InvalidOperationException("The key was exported.");

        /// <inheritdoc />
        public override bool VerifyData(
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature,
            HashAlgorithmName hashAlgorithm,
            RSASignaturePadding padding
        )
        {
            VerifyDataCalls++;
            return rsa.VerifyData(data, signature, hashAlgorithm, padding);
        }
    }
}
