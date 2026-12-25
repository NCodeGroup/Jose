// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Algorithms;

public class KeyedAlgorithmTests : BaseTests
{
    private static AlgorithmKeyType EccKeyType { get; } =
        new(typeof(EccSecretKey), [new KeySizes(256, 256, 0)]);

    private static AlgorithmKeyType RsaKeyType { get; } =
        new(typeof(RsaSecretKey), [new KeySizes(2048, 4096, 1024)]);

    // An algorithm that serves the key types it is given, as ECDH-ES serves EC and OKP keys.
    private sealed class MultiKeyTypeAlgorithm(params AlgorithmKeyType[] keyTypes) : KeyedAlgorithm
    {
        public override string Name => "X-MULTI";

        public override AlgorithmType Type => AlgorithmType.KeyManagement;

        public override IReadOnlyList<AlgorithmKeyType> KeyTypes { get; } = keyTypes;
    }

    #region TryGetKeyType Tests

    [Fact]
    public void TryGetKeyType_WhenSeveralKeyTypesAccept_ReturnsTheFirst()
    {
        var first = new AlgorithmKeyType(typeof(RsaSecretKey), []);
        var algorithm = new MultiKeyTypeAlgorithm(
            first,
            new AlgorithmKeyType(typeof(AsymmetricSecretKey), [])
        );

        Assert.True(algorithm.TryGetKeyType(typeof(RsaSecretKey), out var keyType));
        Assert.Same(first, keyType);
    }

    [Fact]
    public void TryGetKeyType_WhenNoKeyTypeAccepts_ReturnsFalse()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType);

        Assert.False(algorithm.TryGetKeyType(typeof(RsaSecretKey), out var keyType));
        Assert.Null(keyType);
    }

    #endregion

    #region IsKeyCompatible Tests

    [Fact]
    public void IsKeyCompatible_ChecksTheSizesOfTheMatchingKeyType()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType, RsaKeyType);
        using var rsa2048 = RSA.Create(2048);
        using var rsa1024 = RSA.Create(1024);
        using var ecc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = "key" };

        Assert.True(algorithm.IsKeyCompatible(SecretKeyFactory.CreateRsa(metadata, rsa2048)));
        Assert.True(algorithm.IsKeyCompatible(SecretKeyFactory.CreateEcc(metadata, ecc)));
        Assert.False(algorithm.IsKeyCompatible(SecretKeyFactory.CreateRsa(metadata, rsa1024)));
    }

    #endregion

    #region GetCompatibleKey Tests

    [Fact]
    public void GetCompatibleKey_WhenTheKeyIsCompatible_ReturnsItAsTheType()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType, RsaKeyType);
        using var rsa = RSA.Create(2048);
        var secretKey = SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "key" }, rsa);

        var result = algorithm.GetCompatibleKey<RsaSecretKey>(secretKey);

        Assert.Same(secretKey, result);
    }

    [Fact]
    public void GetCompatibleKey_WhenTheKeyIsOfAnotherType_Throws()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType, RsaKeyType);
        using var rsa = RSA.Create(2048);
        var secretKey = SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "key" }, rsa);

        var exception = Assert.Throws<ArgumentException>(() =>
            algorithm.GetCompatibleKey<EccSecretKey>(secretKey)
        );

        Assert.Equal("secretKey", exception.ParamName);
        Assert.StartsWith(
            $"The secret key was expected to be a type of '{typeof(EccSecretKey).FullName}'",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void GetCompatibleKey_WhenNoKeyTypeAcceptsTheKey_Throws()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType);
        using var rsa = RSA.Create(2048);
        var secretKey = SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "key" }, rsa);

        var exception = Assert.Throws<ArgumentException>(() =>
            algorithm.GetCompatibleKey<AsymmetricSecretKey>(secretKey)
        );

        Assert.Equal("secretKey", exception.ParamName);
        Assert.StartsWith(
            $"The secret key of type '{secretKey.GetType().FullName}' is not a type of key",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void GetCompatibleKey_WhenTheKeyHasAnotherSize_Throws()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType, RsaKeyType);
        using var rsa = RSA.Create(1024);
        var secretKey = SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "key" }, rsa);

        var exception = Assert.Throws<ArgumentException>(() =>
            algorithm.GetCompatibleKey<RsaSecretKey>(secretKey)
        );

        Assert.Equal("secretKey", exception.ParamName);
        Assert.StartsWith(
            "The secret key does not have a valid size for this cryptographic algorithm.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    // secp256k1 keys have P-256's size, so only the curve's name refuses a P-256 key.
    [Fact]
    public void GetCompatibleKey_WhenTheKeyIsOnAnotherCurve_Throws()
    {
        var algorithm = new MultiKeyTypeAlgorithm(
            AlgorithmKeyType.OnCurves(typeof(EccSecretKey), [new AlgorithmCurve("secp256k1", 256)])
        );
        using var ecc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = SecretKeyFactory.CreateEcc(new KeyMetadata { KeyId = "key" }, ecc);

        var exception = Assert.Throws<ArgumentException>(() =>
            algorithm.GetCompatibleKey<EccSecretKey>(secretKey)
        );

        Assert.Equal("secretKey", exception.ParamName);
        Assert.StartsWith(
            "The secret key is not on a curve that this cryptographic algorithm accepts.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void GetCompatibleKey_WhenTheKeyIsNull_Throws()
    {
        var algorithm = new MultiKeyTypeAlgorithm(RsaKeyType);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            algorithm.GetCompatibleKey<RsaSecretKey>(null!)
        );

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region AcceptsOnly Tests

    [Fact]
    public void AcceptsOnly_WhenEveryKeyTypeDerivesFromTheFamily_ReturnsTrue()
    {
        var algorithm = new MultiKeyTypeAlgorithm(EccKeyType, RsaKeyType);

        Assert.True(algorithm.AcceptsOnly<AsymmetricSecretKey>());
        Assert.False(algorithm.AcceptsOnly<RsaSecretKey>());
        Assert.False(algorithm.AcceptsOnly<SymmetricSecretKey>());
    }

    [Fact]
    public void AcceptsOnly_WhenNoKeyType_ReturnsFalse()
    {
        Assert.False(new MultiKeyTypeAlgorithm().AcceptsOnly<SecretKey>());
    }

    #endregion
}
