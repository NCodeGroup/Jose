// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Jose.netstandard1_4;
using NCode.Jose.Algorithms.Signature;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Algorithms.Signature;

public class EccSignatureAlgorithmTests : BaseTests
{
    [Fact]
    public void Name_ReturnsName()
    {
        const string algorithmName = nameof(algorithmName);
        var anyValidHashAlgorithmName = HashAlgorithmName.SHA384;

        var algorithm = EccSignatureAlgorithmFactory.Create(
            algorithmName,
            ECCurve.NamedCurves.nistP384,
            anyValidHashAlgorithmName
        );
        Assert.Equal(algorithmName, algorithm.Name);
    }

    [Fact]
    public void KeyTypes_ReturnsEccSecretKey()
    {
        const string algorithmName = nameof(algorithmName);
        var anyValidHashAlgorithmName = HashAlgorithmName.SHA384;

        var algorithm = EccSignatureAlgorithmFactory.Create(
            algorithmName,
            ECCurve.NamedCurves.nistP384,
            anyValidHashAlgorithmName
        );
        Assert.Equal(typeof(EccSecretKey), Assert.Single(algorithm.KeyTypes).KeyClrType);
    }

    public static IEnumerable<object[]> GetKeyBitSizesTestData()
    {
        yield return new object[] { ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, 256 };
        yield return new object[] { ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, 384 };
        yield return new object[] { ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512, 521 };
    }

    [Theory]
    [MemberData(nameof(GetKeyBitSizesTestData))]
    public void KeyBitSizes_WhenGivenHashAlgorithm_ReturnsExpected(
        ECCurve curve,
        HashAlgorithmName hashAlgorithmName,
        int expected
    )
    {
        const string algorithmName = nameof(algorithmName);

        var algorithm = EccSignatureAlgorithmFactory.Create(
            algorithmName,
            curve,
            hashAlgorithmName
        );
        var result = Assert.Single(Assert.Single(algorithm.KeyTypes).KeyBitSizes);
        Assert.Equal(expected, result.MinSize);
        Assert.Equal(expected, result.MaxSize);
        Assert.Equal(0, result.SkipSize);
    }

    public static IEnumerable<object[]> GetSignatureSizeBitsTestData()
    {
        // ECDSA signatures are twice the size of the key size rounded up to the nearest byte
        yield return new object[] { ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, 64 };
        yield return new object[] { ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, 96 };
        yield return new object[] { ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512, 132 };
    }

    [Theory]
    [MemberData(nameof(GetSignatureSizeBitsTestData))]
    public void GetSignatureSizeBytes_WhenGivenHashAlgorithm_ReturnsExpected(
        ECCurve curve,
        HashAlgorithmName hashAlgorithmName,
        int expected
    )
    {
        const string algorithmName = nameof(algorithmName);

        var keySizeBits = Random.Shared.Next();

        var algorithm = EccSignatureAlgorithmFactory.Create(
            algorithmName,
            curve,
            hashAlgorithmName
        );
        var result = algorithm.GetSignatureSizeBytes(keySizeBits);
        Assert.Equal(expected, result);
    }

    public static IEnumerable<object[]> GetRoundTripTestData()
    {
        yield return new object[] { ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256 };
        yield return new object[] { ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384 };
        yield return new object[] { ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512 };
    }

    [Theory]
    [MemberData(nameof(GetRoundTripTestData))]
    public void RoundTrip_SignsAndVerifies(ECCurve curve, HashAlgorithmName hashAlgorithmName)
    {
        const string keyId = nameof(keyId);
        const string algorithmName = nameof(algorithmName);

        var metadata = new KeyMetadata { KeyId = keyId };
        using var key = ECDsa.Create(curve);
        var secretKey = SecretKeyFactory.CreateEcc(metadata, key);

        var algorithm = EccSignatureAlgorithmFactory.Create(
            algorithmName,
            curve,
            hashAlgorithmName
        );
        var hashSizeBytes = algorithm.GetSignatureSizeBytes(secretKey.KeySizeBits);

        var dataSizeBytes = Random.Shared.Next(128, 1024);
        Span<byte> inputData = stackalloc byte[dataSizeBytes];
        Span<byte> signature = stackalloc byte[hashSizeBytes];

        RandomNumberGenerator.Fill(inputData);

        var signResult = algorithm.TrySign(
            secretKey,
            inputData,
            signature,
            out var signBytesWritten
        );
        Assert.True(signResult);
        Assert.Equal(hashSizeBytes, signBytesWritten);

        var controlAlgorithm = new EcdsaUsingSha(secretKey.KeySizeBits);
        var controlHash = controlAlgorithm.Sign(inputData.ToArray(), key);
        Assert.Equal(hashSizeBytes, controlHash.Length);

        var verifyResult = algorithm.Verify(secretKey, inputData, signature);
        Assert.True(verifyResult);

        var verifyHashFromControl = algorithm.Verify(secretKey, inputData, controlHash);
        Assert.True(verifyHashFromControl);

        var verifyHashUsingControl = controlAlgorithm.Verify(
            signature.ToArray(),
            inputData.ToArray(),
            key
        );
        Assert.True(verifyHashUsingControl);
    }

    private static EccSignatureAlgorithm CreateEs256Algorithm() =>
        EccSignatureAlgorithmFactory.Create(
            "ES256",
            ECCurve.NamedCurves.nistP256,
            HashAlgorithmName.SHA256
        );

    private static EccSecretKey CreateBrainpoolP256Key()
    {
        var metadata = new KeyMetadata { KeyId = "keyId" };
        using var key = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        return SecretKeyFactory.CreateEcc(metadata, key);
    }

    [Fact]
    public void IsKeyCompatible_WhenCurveMatches_ReturnsTrue()
    {
        var metadata = new KeyMetadata { KeyId = "keyId" };
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = SecretKeyFactory.CreateEcc(metadata, key);

        var algorithm = CreateEs256Algorithm();
        Assert.True(algorithm.IsKeyCompatible(secretKey));
    }

    [Fact]
    public void IsKeyCompatible_WhenSameSizeDifferentCurve_ReturnsFalse()
    {
        var secretKey = CreateBrainpoolP256Key();

        var algorithm = CreateEs256Algorithm();
        Assert.False(algorithm.IsKeyCompatible(secretKey));
    }

    public static IEnumerable<object[]> GetLargerCurveMatchesTestData()
    {
        yield return ["ES384", ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384];
        yield return ["ES512", ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512];
    }

    [Theory]
    [MemberData(nameof(GetLargerCurveMatchesTestData))]
    public void IsKeyCompatible_WhenEs384OrEs512CurveMatches_ReturnsTrue(
        string algorithmName,
        ECCurve curve,
        HashAlgorithmName hashAlgorithmName
    )
    {
        var metadata = new KeyMetadata { KeyId = "keyId" };
        using var key = ECDsa.Create(curve);
        var secretKey = SecretKeyFactory.CreateEcc(metadata, key);

        var algorithm = EccSignatureAlgorithmFactory.Create(
            algorithmName,
            curve,
            hashAlgorithmName
        );
        Assert.True(algorithm.IsKeyCompatible(secretKey));
    }

    [Fact]
    public void IsKeyCompatible_WhenEs384AndSameSizeDifferentCurve_ReturnsFalse()
    {
        var metadata = new KeyMetadata { KeyId = "keyId" };
        using var key = ECDsa.Create(ECCurve.NamedCurves.brainpoolP384r1);
        var secretKey = SecretKeyFactory.CreateEcc(metadata, key);

        var algorithm = EccSignatureAlgorithmFactory.Create(
            "ES384",
            ECCurve.NamedCurves.nistP384,
            HashAlgorithmName.SHA384
        );

        Assert.Equal(384, secretKey.KeySizeBits);
        Assert.False(algorithm.IsKeyCompatible(secretKey));
    }

    [Fact]
    public void IsKeyCompatible_WhenEs512AndSameSizeDifferentCurve_ReturnsFalse()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.brainpoolP512r1);
        var secretKey = new StubEccSecretKey(key, "brainpoolP512r1", curveSizeBits: 521);

        var algorithm = EccSignatureAlgorithmFactory.Create(
            "ES512",
            ECCurve.NamedCurves.nistP521,
            HashAlgorithmName.SHA512
        );

        Assert.Equal(521, secretKey.KeySizeBits);
        Assert.False(algorithm.IsKeyCompatible(secretKey));
    }

    [Fact]
    public void TrySign_WhenSameSizeDifferentCurve_Throws()
    {
        var secretKey = CreateBrainpoolP256Key();
        var algorithm = CreateEs256Algorithm();
        var signature = new byte[64];

        Assert.Throws<ArgumentException>(() =>
            algorithm.TrySign(secretKey, new byte[16], signature, out _)
        );
    }

    [Fact]
    public void Verify_WhenSameSizeDifferentCurve_Throws()
    {
        var secretKey = CreateBrainpoolP256Key();
        var algorithm = CreateEs256Algorithm();

        Assert.Throws<ArgumentException>(() =>
            algorithm.Verify(secretKey, new byte[16], new byte[64])
        );
    }

    [Fact]
    public void TrySign_WhenSameKeySignsTwice_ExportsCurveOnce()
    {
        using var source = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = new CountingEccSecretKey(source);
        var algorithm = CreateEs256Algorithm();
        var signature = new byte[64];

        Assert.True(algorithm.TrySign(secretKey, new byte[16], signature, out _));
        Assert.True(algorithm.TrySign(secretKey, new byte[16], signature, out _));

        Assert.Equal(1, secretKey.ParameterExports);
    }

    [Fact]
    public void Verify_WhenSameKeyVerifiesTwice_ExportsCurveOnce()
    {
        using var source = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = new CountingEccSecretKey(source);
        var algorithm = CreateEs256Algorithm();
        var data = new byte[16];
        var signature = source.SignData(data, HashAlgorithmName.SHA256);

        Assert.True(algorithm.Verify(secretKey, data, signature));
        Assert.True(algorithm.Verify(secretKey, data, signature));

        Assert.Equal(1, secretKey.ParameterExports);
    }

    [Fact]
    public void Verify_WhenSameKeyVerifiesTwice_VerifiesSecondThroughKey()
    {
        using var source = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = new RecordingEccSecretKey(source);
        var algorithm = CreateEs256Algorithm();
        var data = new byte[16];
        var signature = source.SignData(data, HashAlgorithmName.SHA256);

        Assert.True(algorithm.Verify(secretKey, data, signature));
        Assert.True(algorithm.Verify(secretKey, data, signature));

        Assert.Equal(1, secretKey.Exports);
        Assert.Equal(1, secretKey.VerifyDataCalls);
    }

    [Fact]
    public void Verify_WhenKeyVerifiesOnce_ExportsKeyOnce()
    {
        using var source = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = new RecordingEccSecretKey(source);
        var algorithm = CreateEs256Algorithm();
        var data = new byte[16];
        var signature = source.SignData(data, HashAlgorithmName.SHA256);

        Assert.True(algorithm.Verify(secretKey, data, signature));

        Assert.Equal(1, secretKey.Exports);
        Assert.Equal(0, secretKey.VerifyDataCalls);
    }

    [Fact]
    public void TrySign_WhenSameSizeDifferentCurveSignsTwice_ThrowsBothTimes()
    {
        // The key names the algorithm's curve, so it passes the check by name, and holds material on another curve,
        // which only the check by the curve itself rejects.
        using var key = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var secretKey = new StubEccSecretKey(key, "P-256", curveSizeBits: 256);
        var algorithm = CreateEs256Algorithm();
        var signature = new byte[64];

        var first = Assert.Throws<ArgumentException>(() =>
            algorithm.TrySign(secretKey, new byte[16], signature, out _)
        );
        var second = Assert.Throws<ArgumentException>(() =>
            algorithm.TrySign(secretKey, new byte[16], signature, out _)
        );

        const string curveMessage =
            "The secret key's elliptic curve is not valid for this cryptographic algorithm.";
        Assert.Equal("secretKey", first.ParamName);
        Assert.StartsWith(curveMessage, first.Message);
        Assert.Equal("secretKey", second.ParamName);
        Assert.StartsWith(curveMessage, second.Message);
    }

    /// <summary>
    /// A P-256 key whose exported <see cref="ECDsa"/> counts the exports of its parameters, the way an operation reads
    /// the key's curve from the platform key.
    /// </summary>
    /// <param name="ecdsa">The key whose parameters each exported <see cref="ECDsa"/> imports.</param>
    private sealed class CountingEccSecretKey(ECDsa ecdsa)
        : EccSecretKey(
            new KeyMetadata { KeyId = "keyId" },
            "P-256",
            curveSizeBits: 256,
            certificateRawData: null
        )
    {
        /// <summary>
        /// Gets or sets how many times an <see cref="ECDsa"/> this key exported has exported its parameters.
        /// </summary>
        public int ParameterExports { get; set; }

        /// <inheritdoc />
        public override bool HasPrivateKey => true;

        /// <inheritdoc />
        public override ECDsa ExportECDsa() =>
            new CountingECDsa(
                ECDsa.Create(ecdsa.ExportParameters(includePrivateParameters: true)),
                this
            );

        /// <inheritdoc />
        public override ECDiffieHellman ExportECDiffieHellman() =>
            throw new NotSupportedException();
    }

    /// <summary>
    /// An <see cref="ECDsa"/> that signs and verifies through the one it wraps and counts each export of its parameters
    /// on the key that exported it.
    /// </summary>
    /// <param name="inner">The <see cref="ECDsa"/> that signs and verifies, which this instance disposes.</param>
    /// <param name="owner">The key whose count each export of the parameters raises.</param>
    private sealed class CountingECDsa(ECDsa inner, CountingEccSecretKey owner) : ECDsa
    {
        /// <inheritdoc />
        public override int KeySize
        {
            get => inner.KeySize;
            set => throw new NotSupportedException();
        }

        /// <inheritdoc />
        public override byte[] SignHash(byte[] hash) => inner.SignHash(hash);

        /// <inheritdoc />
        public override bool VerifyHash(byte[] hash, byte[] signature) =>
            inner.VerifyHash(hash, signature);

        /// <inheritdoc />
        public override ECParameters ExportParameters(bool includePrivateParameters)
        {
            owner.ParameterExports++;
            return inner.ExportParameters(includePrivateParameters);
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                inner.Dispose();

            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// A P-256 key that holds only its public half, verifies through the <see cref="ECDsa"/> it wraps, and counts each
    /// export and each verification it makes itself.
    /// </summary>
    /// <param name="ecdsa">The key whose public half each export copies, and that verifies each signature.</param>
    private sealed class RecordingEccSecretKey(ECDsa ecdsa)
        : EccSecretKey(
            new KeyMetadata { KeyId = "keyId" },
            "P-256",
            curveSizeBits: 256,
            certificateRawData: null
        )
    {
        /// <summary>
        /// Gets or sets how many times the key was exported as an <see cref="ECDsa"/>.
        /// </summary>
        public int Exports { get; set; }

        /// <summary>
        /// Gets or sets how many times the key verified a signature itself.
        /// </summary>
        public int VerifyDataCalls { get; set; }

        /// <inheritdoc />
        public override bool HasPrivateKey => false;

        /// <inheritdoc />
        public override ECDsa ExportECDsa()
        {
            Exports++;
            return ECDsa.Create(ecdsa.ExportParameters(includePrivateParameters: false));
        }

        /// <inheritdoc />
        public override ECDiffieHellman ExportECDiffieHellman() =>
            throw new NotSupportedException();

        /// <inheritdoc />
        public override bool VerifyData(
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature,
            HashAlgorithmName hashAlgorithm
        )
        {
            VerifyDataCalls++;
            return ecdsa.VerifyData(data, signature, hashAlgorithm);
        }
    }

    private sealed class StubEccSecretKey(ECDsa ecdsa, string curveName, int curveSizeBits)
        : EccSecretKey(
            new KeyMetadata { KeyId = "keyId" },
            curveName,
            curveSizeBits,
            certificateRawData: null
        )
    {
        public override bool HasPrivateKey => true;

        public override ECDsa ExportECDsa() =>
            ECDsa.Create(ecdsa.ExportParameters(includePrivateParameters: true));

        public override ECDiffieHellman ExportECDiffieHellman() =>
            throw new NotSupportedException();
    }
}
