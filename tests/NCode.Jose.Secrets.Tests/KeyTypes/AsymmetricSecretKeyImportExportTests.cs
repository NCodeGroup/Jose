// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

// See ADR-1560 (public-key import).
public class AsymmetricSecretKeyImportExportTests : BaseTests
{
    private static KeyMetadata Metadata { get; } =
        new()
        {
            KeyId = "kid-1",
            Use = "sig",
            Algorithm = "RS256",
        };

    private ISecretKeyFactory Factory { get; }

    public AsymmetricSecretKeyImportExportTests()
    {
        Factory = new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            new DefaultEccCurveCatalog([])
        );
    }

    private RsaSecretKeyTypeDescriptor Rsa() => new(Factory);

    private EccSecretKeyTypeDescriptor Ecc() => new(Factory, new DefaultEccCurveCatalog([]));

    private SymmetricSecretKeyTypeDescriptor Symmetric() => new(Factory);

    // Reads a key-type-specific JWK member (for example 'n' or 'x') by name.
    private static string? Member(JsonWebKey jwk, string name) => jwk.GetMember(name);

    // Imports public key material and returns a copy of the canonical DER the descriptor wrote, so a test can feed it
    // back into DeserializeKeyMaterial, mirroring the persistence path.
    private static ImportedSecretKeyMaterial Import(
        ISecretKeyTypeDescriptor descriptor,
        SecretKeyImportParameters parameters,
        out byte[] keyMaterial
    )
    {
        var buffer = BufferFactory.CreateArrayBufferWriter();
        var material = descriptor.ImportPublicKeyMaterial(parameters, ref buffer);
        keyMaterial = buffer.WrittenSpan.ToArray();
        return material;
    }

    #region RSA import

    [Fact]
    public void Rsa_ImportPem_ProducesSpkiMaterial()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        var material = Import(
            Rsa(),
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = pem,
            },
            out _
        );

        Assert.Equal(SecretEncodings.Spki, material.SecretEncoding);
        Assert.Equal(2048, material.KeySizeBits);
    }

    [Fact]
    public void Rsa_ImportCertificate_ProducesX509Material()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(1)
        );
        var base64Der = BinaryTextEncoding.EncodeToString(
            certificate.Export(X509ContentType.Cert),
            BinaryTextFormat.Base64
        );

        var material = Import(
            Rsa(),
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Certificate,
                KeyMaterial = base64Der,
            },
            out _
        );

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(2048, material.KeySizeBits);
    }

    [Fact]
    public void Rsa_ImportPem_WithPrivateKey_IsRejected()
    {
        using var rsa = RSA.Create(2048);
        var privatePem = rsa.ExportPkcs8PrivateKeyPem();

        Assert.Throws<ArgumentException>(() =>
            Import(
                Rsa(),
                new SecretKeyImportParameters
                {
                    Format = SecretKeyImportFormats.Pem,
                    KeyMaterial = privatePem,
                },
                out _
            )
        );
    }

    #endregion

    #region RSA deserialize + export round-trip

    [Fact]
    public void Rsa_ImportDeserializeExport_RoundTripsPublicKey()
    {
        using var rsa = RSA.Create(2048);
        var original = rsa.ExportParameters(includePrivateParameters: false);
        var expectedModulus = BinaryTextEncoding.EncodeToString(
            original.Modulus!,
            BinaryTextFormat.Base64UrlStrict
        );
        var expectedExponent = BinaryTextEncoding.EncodeToString(
            original.Exponent!,
            BinaryTextFormat.Base64UrlStrict
        );
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        var descriptor = Rsa();
        var material = Import(
            descriptor,
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = pem,
            },
            out var keyMaterial
        );

        var secretKey = (RsaSecretKey)
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial);

        var exported = descriptor.ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal("RSA", exported.Jwk.KeyType);
        Assert.Equal(expectedModulus, Member(exported.Jwk, "n"));
        Assert.Equal(expectedExponent, Member(exported.Jwk, "e"));
        Assert.Equal("kid-1", exported.Jwk.KeyId);
        Assert.Contains("-----BEGIN PUBLIC KEY-----", exported.Pem);
    }

    [Fact]
    public void Rsa_ExportPublicKey_WritesKidUseAndAlgFromMetadata()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        var descriptor = Rsa();
        var material = Import(
            descriptor,
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = pem,
            },
            out var keyMaterial
        );

        var secretKey = (RsaSecretKey)
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial);

        var exported = descriptor.ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal("kid-1", exported.Jwk.KeyId);
        Assert.Equal("sig", exported.Jwk.PublicKeyUse);
        Assert.Equal("RS256", exported.Jwk.Algorithm);
    }

    #endregion

    #region ECC import + round-trip

    [Fact]
    public void Ecc_ImportDeserializeExport_RoundTripsPublicKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var original = ecdsa.ExportParameters(includePrivateParameters: false);
        var expectedX = BinaryTextEncoding.EncodeToString(
            original.Q.X!,
            BinaryTextFormat.Base64UrlStrict
        );
        var expectedY = BinaryTextEncoding.EncodeToString(
            original.Q.Y!,
            BinaryTextFormat.Base64UrlStrict
        );
        var pem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var descriptor = Ecc();
        var material = Import(
            descriptor,
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = pem,
            },
            out var keyMaterial
        );

        var secretKey = (EccSecretKey)
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial);

        var exported = descriptor.ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal("EC", exported.Jwk.KeyType);
        Assert.Equal("P-256", Member(exported.Jwk, "crv"));
        Assert.Equal(expectedX, Member(exported.Jwk, "x"));
        Assert.Equal(expectedY, Member(exported.Jwk, "y"));
    }

    // See ADR-1561: a JSON Web Key names a curve by its OID alone, so a key on a curve the catalog does not hold is
    // not published under the name of a curve of its size.
    [Fact]
    public void Ecc_ExportPublicKey_WhenTheCatalogDoesNotHoldTheCurve_ReturnsNull()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var secretKey = Factory.CreateEcc(Metadata, ecdsa);

        Assert.Null(Ecc().ExportPublicKey(secretKey));
    }

    #endregion

    #region Symmetric does not support public-key import or export

    [Fact]
    public void Symmetric_DoesNotSupportPublicKeyImportOrExport()
    {
        var descriptor = Symmetric();

        Assert.Empty(descriptor.PublicKeyImportFormats);
        Assert.False(descriptor.SupportsPublicKeyExport);
    }

    [Fact]
    public void Asymmetric_PublicKeyImportFormats_ArePemAndCertificate()
    {
        string[] expected = [SecretKeyImportFormats.Pem, SecretKeyImportFormats.Certificate];

        Assert.Equal(expected, Rsa().PublicKeyImportFormats);
        Assert.Equal(expected, Ecc().PublicKeyImportFormats);
    }

    [Theory]
    [InlineData("openssh")]
    [InlineData("JWK")]
    public void Rsa_ImportPublicKeyMaterial_WithAnUnknownFormat_IsRejected(string format)
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            Import(
                Rsa(),
                new SecretKeyImportParameters { Format = format, KeyMaterial = "{}" },
                out _
            )
        );

        Assert.Contains($"'{format}'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Symmetric_ImportPublicKeyMaterial_Throws()
    {
        Assert.Throws<NotSupportedException>(() =>
            Import(
                Symmetric(),
                new SecretKeyImportParameters
                {
                    Format = SecretKeyImportFormats.Pem,
                    KeyMaterial = "{}",
                },
                out _
            )
        );
    }

    #endregion
}
