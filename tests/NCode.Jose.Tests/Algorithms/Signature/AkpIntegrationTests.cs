// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.Algorithms.Signature;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.KeyTypes;
using NCode.Jwk;

namespace NCode.Jose.Tests.Algorithms.Signature;

/// <summary>
/// End-to-end tests over the AKP secret-key descriptor and the <c>ML-DSA</c> (FIPS 204 / RFC 9964) signature algorithm:
/// generate → sign → verify, and public-key export/re-import round-trips through JWK and PEM. The tests no-op where the
/// running OS does not provide ML-DSA (<see cref="MLDsa.IsSupported"/>).
/// </summary>
public class AkpIntegrationTests
{
    #region Helpers

    private static AkpSecretKeyTypeDescriptor CreateDescriptor() =>
        new(BaseTests.SecretKeyMaterialProtector);

    private static AkpJsonWebKeyProjection CreateProjection() => new();

    private static MLDsaAlgorithm Resolve(string name) =>
        name switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };

    private static MlDsaSignatureAlgorithm CreateAlgorithm(string name) =>
        new(name, Resolve(name), HashAlgorithmName.SHA256);

    private static int KeySizeBitsOf(string name) => Resolve(name).PublicKeySizeInBytes * 8;

    private static AkpSecretKey GeneratePrivateKey(
        AkpSecretKeyTypeDescriptor descriptor,
        string name
    )
    {
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = KeySizeBitsOf(name),
            Curve = name,
        };
        using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        IBufferWriter<byte> keyMaterialWriter = keyMaterial;
        using var generated = descriptor.GenerateKeyMaterial(parameters, ref keyMaterialWriter);

        Assert.Equal(SecretEncodings.Pkcs8, generated.SecretEncoding);

        var metadata = new KeyMetadata { KeyId = "kid-test", Use = "sig" };
        var secretKey = descriptor.DeserializeKeyMaterial(
            metadata,
            SecretEncodings.Pkcs8,
            keyMaterial.WrittenSpan
        );

        var akpSecretKey = Assert.IsType<AkpSecretKey>(secretKey, exactMatch: false);
        Assert.True(akpSecretKey.HasPrivateKey);
        Assert.Equal(name, akpSecretKey.AlgorithmName);
        return akpSecretKey;
    }

    private static AkpSecretKey ImportPublicKey(
        AkpSecretKeyTypeDescriptor descriptor,
        string format,
        string keyMaterial
    )
    {
        var parameters = new SecretKeyImportParameters
        {
            Format = format,
            KeyMaterial = keyMaterial,
        };
        var spki = BufferFactory.CreateArrayBufferWriter();
        var imported = descriptor.ImportPublicKeyMaterial(parameters, ref spki);

        Assert.Equal(SecretEncodings.Spki, imported.SecretEncoding);

        var metadata = new KeyMetadata { KeyId = "kid-test", Use = "sig" };
        var secretKey = descriptor.DeserializeKeyMaterial(
            metadata,
            SecretEncodings.Spki,
            spki.WrittenSpan
        );
        return Assert.IsType<AkpSecretKey>(secretKey, exactMatch: false);
    }

    private static AkpSecretKey ImportJwk(AkpSecretKeyTypeDescriptor descriptor, JsonWebKey jwk)
    {
        var parameters = CreateProjection().ReadPublicKey(jwk.AsElement());
        return ImportPublicKey(descriptor, parameters.Format, parameters.KeyMaterial);
    }

    #endregion

    #region GenerateSignVerify

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void GenerateSignVerify_RoundTrips(string name)
    {
        if (!MLDsa.IsSupported)
            return;

        var descriptor = CreateDescriptor();
        var algorithm = CreateAlgorithm(name);
        var secretKey = GeneratePrivateKey(descriptor, name);

        var message = "the quick brown fox"u8.ToArray();
        var signature = new byte[algorithm.GetSignatureSizeBytes(KeySizeBitsOf(name))];

        var signed = algorithm.TrySign(secretKey, message, signature, out var bytesWritten);

        Assert.True(signed);
        Assert.Equal(signature.Length, bytesWritten);
        Assert.True(algorithm.Verify(secretKey, message, signature));
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void Verify_WhenMessageTampered_ReturnsFalse(string name)
    {
        if (!MLDsa.IsSupported)
            return;

        var descriptor = CreateDescriptor();
        var algorithm = CreateAlgorithm(name);
        var secretKey = GeneratePrivateKey(descriptor, name);

        var message = "authentic payload"u8.ToArray();
        var signature = new byte[algorithm.GetSignatureSizeBytes(KeySizeBitsOf(name))];
        Assert.True(algorithm.TrySign(secretKey, message, signature, out _));

        var tampered = (byte[])message.Clone();
        tampered[0] ^= 0xFF;

        Assert.False(algorithm.Verify(secretKey, tampered, signature));
    }

    #endregion

    #region PublicKeyExportImport

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void ExportPublicKey_ThenReadPublicKey_VerifiesSignatureWithPublicKey(string name)
    {
        if (!MLDsa.IsSupported)
            return;

        var descriptor = CreateDescriptor();
        var algorithm = CreateAlgorithm(name);
        var privateKey = GeneratePrivateKey(descriptor, name);

        var message = "jwk round-trip"u8.ToArray();
        var signature = new byte[algorithm.GetSignatureSizeBytes(KeySizeBitsOf(name))];
        Assert.True(algorithm.TrySign(privateKey, message, signature, out _));

        var exported = CreateProjection().ExportPublicKey(privateKey);
        Assert.NotNull(exported);
        Assert.Equal("AKP", exported.KeyType);
        Assert.Equal(name, exported.Algorithm);

        var publicKey = ImportJwk(descriptor, exported);

        Assert.False(publicKey.HasPrivateKey);
        Assert.True(algorithm.Verify(publicKey, message, signature));
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void ExportImportPem_VerifiesSignatureWithPublicKey(string name)
    {
        if (!MLDsa.IsSupported)
            return;

        var descriptor = CreateDescriptor();
        var algorithm = CreateAlgorithm(name);
        var privateKey = GeneratePrivateKey(descriptor, name);

        var message = "pem round-trip"u8.ToArray();
        var signature = new byte[algorithm.GetSignatureSizeBytes(KeySizeBitsOf(name))];
        Assert.True(algorithm.TrySign(privateKey, message, signature, out _));

        var exported = descriptor.ExportPublicKey(privateKey);
        Assert.NotNull(exported);

        var publicKey = ImportPublicKey(descriptor, SecretKeyImportFormats.Pem, exported.Pem);

        Assert.False(publicKey.HasPrivateKey);
        Assert.True(algorithm.Verify(publicKey, message, signature));
    }

    [Fact]
    public void ExportPublicKey_WhenMetadataIsSet_WritesKidAndUse()
    {
        if (!MLDsa.IsSupported)
            return;

        const string keyId = "kid-test";
        const string use = "sig";
        var descriptor = CreateDescriptor();
        var privateKey = GeneratePrivateKey(descriptor, "ML-DSA-44");

        var exported = CreateProjection().ExportPublicKey(privateKey);

        Assert.NotNull(exported);
        Assert.Equal(keyId, exported.KeyId);
        Assert.Equal(use, exported.PublicKeyUse);
    }

    [Theory]
    [InlineData("ML-DSA-65")]
    public void TrySign_WhenPublicOnlyKey_Throws(string name)
    {
        if (!MLDsa.IsSupported)
            return;

        var descriptor = CreateDescriptor();
        var algorithm = CreateAlgorithm(name);
        var privateKey = GeneratePrivateKey(descriptor, name);

        var exported = CreateProjection().ExportPublicKey(privateKey);
        Assert.NotNull(exported);
        var publicKey = ImportJwk(descriptor, exported);

        var signature = new byte[algorithm.GetSignatureSizeBytes(KeySizeBitsOf(name))];

        Assert.Throws<InvalidOperationException>(() =>
            algorithm.TrySign(publicKey, "x"u8, signature, out _)
        );
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void GenerateKeyMaterial_StoresThePrivateKeysSubjectPublicKeyInfo(string name)
    {
        if (!MLDsa.IsSupported)
            return;

        var descriptor = CreateDescriptor();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = KeySizeBitsOf(name),
            Curve = name,
        };
        using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        IBufferWriter<byte> keyMaterialWriter = keyMaterial;
        using var generated = descriptor.GenerateKeyMaterial(parameters, ref keyMaterialWriter);
        Assert.NotNull(generated.PublicKey);

        var metadata = new KeyMetadata { KeyId = "kid-test", Use = "sig" };
        var privateKey = descriptor.DeserializeKeyMaterial(
            metadata,
            SecretEncodings.Pkcs8,
            keyMaterial.WrittenSpan
        );
        var publicKey = descriptor.DeserializeKeyMaterial(
            metadata,
            SecretEncodings.Spki,
            BinaryTextEncoding.DecodeToArray(generated.PublicKey, BinaryTextFormat.Base64UrlStrict)
        );

        var asymmetricPrivateKey = Assert.IsType<AsymmetricSecretKey>(
            privateKey,
            exactMatch: false
        );
        var asymmetricPublicKey = Assert.IsType<AsymmetricSecretKey>(publicKey, exactMatch: false);
        Assert.Equal(
            asymmetricPrivateKey.ExportSubjectPublicKeyInfoPem(),
            asymmetricPublicKey.ExportSubjectPublicKeyInfoPem()
        );
    }

    [Fact]
    public void JwkKeyType_IsAkp()
    {
        Assert.Same(JsonWebKeyTypeDescriptors.Akp, CreateProjection().JwkKeyType);
    }

    [Theory]
    [InlineData("priv")]
    [InlineData("d")]
    public void ReadPublicKey_WhenPrivateMemberPresent_Throws(string privateMember)
    {
        var jwk = $$"""{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA","{{privateMember}}":"AAAA"}""";
        var element = JsonElement.Parse(jwk);

        var exception = Assert.Throws<ArgumentException>(() =>
            CreateProjection().ReadPublicKey(element)
        );

        Assert.Contains("private key material", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
