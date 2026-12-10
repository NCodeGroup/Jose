// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.KeyTypes;
using NCode.Jwk;

namespace NCode.Jose.Tests.JsonWebKeys;

// See ADR-1592 (the JSON Web Key projections) and ADR-1560 (public-key import).
public class AsymmetricJsonWebKeyProjectionTests : BaseTests
{
    private static KeyMetadata Metadata { get; } =
        new()
        {
            KeyId = "kid-1",
            Use = "sig",
            Algorithm = "RS256",
        };

    private ISecretKeyFactory Factory { get; }

    public AsymmetricJsonWebKeyProjectionTests()
    {
        Factory = new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            new DefaultEccCurveCatalog([])
        );
    }

    private RsaSecretKeyTypeDescriptor Rsa() => new(Factory);

    private EccSecretKeyTypeDescriptor Ecc() => new(Factory, new DefaultEccCurveCatalog([]));

    private static RsaJsonWebKeyProjection RsaProjection() => new();

    private static EccJsonWebKeyProjection EccProjection() => new(new DefaultEccCurveCatalog([]));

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

    // Reads the public JWK through the projection and imports what it returns through the descriptor.
    private static ImportedSecretKeyMaterial ImportJwk(
        ISecretKeyTypeDescriptor descriptor,
        IJsonWebKeyProjection projection,
        string jwk,
        out byte[] keyMaterial
    )
    {
        var element = JsonElement.Parse(jwk);
        var parameters = projection.ReadPublicKey(element);
        return Import(descriptor, parameters, out keyMaterial);
    }

    #region RSA import

    [Fact]
    public void Rsa_ImportJwk_ProducesSpkiMaterial()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = $$"""
            {"kty":"RSA","n":"{{BinaryTextEncoding.EncodeToString(
                parameters.Modulus!,
                BinaryTextFormat.Base64UrlStrict
            )}}","e":"{{BinaryTextEncoding.EncodeToString(
                parameters.Exponent!,
                BinaryTextFormat.Base64UrlStrict
            )}}"}
            """;

        var material = ImportJwk(Rsa(), RsaProjection(), jwk, out _);

        Assert.Equal(SecretEncodings.Spki, material.SecretEncoding);
        Assert.Equal(2048, material.KeySizeBits);
    }

    [Fact]
    public void Rsa_ImportJwk_WithPrivateComponent_IsRejected()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: true);
        var jwk = $$"""
            {"kty":"RSA","n":"{{BinaryTextEncoding.EncodeToString(
                parameters.Modulus!,
                BinaryTextFormat.Base64UrlStrict
            )}}","e":"{{BinaryTextEncoding.EncodeToString(
                parameters.Exponent!,
                BinaryTextFormat.Base64UrlStrict
            )}}","d":"{{BinaryTextEncoding.EncodeToString(
                parameters.D!,
                BinaryTextFormat.Base64UrlStrict
            )}}"}
            """;

        Assert.Throws<ArgumentException>(() => ImportJwk(Rsa(), RsaProjection(), jwk, out _));
    }

    [Fact]
    public void Rsa_ImportJwk_WithPrivatePrimeButNoPrivateExponent_IsRejected()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: true);
        var jwk = $$"""
            {"kty":"RSA","n":"{{BinaryTextEncoding.EncodeToString(
                parameters.Modulus!,
                BinaryTextFormat.Base64UrlStrict
            )}}","e":"{{BinaryTextEncoding.EncodeToString(
                parameters.Exponent!,
                BinaryTextFormat.Base64UrlStrict
            )}}","p":"{{BinaryTextEncoding.EncodeToString(
                parameters.P!,
                BinaryTextFormat.Base64UrlStrict
            )}}"}
            """;

        Assert.Throws<ArgumentException>(() => ImportJwk(Rsa(), RsaProjection(), jwk, out _));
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

        var exported = RsaProjection().ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal("RSA", exported.KeyType);
        Assert.Equal(expectedModulus, Member(exported, "n"));
        Assert.Equal(expectedExponent, Member(exported, "e"));
        Assert.Equal("kid-1", exported.KeyId);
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

        var exported = RsaProjection().ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal("kid-1", exported.KeyId);
        Assert.Equal("sig", exported.PublicKeyUse);
        Assert.Equal("RS256", exported.Algorithm);
    }

    #endregion

    #region ECC import + round-trip

    [Fact]
    public void Ecc_ImportJwk_ProducesSpkiMaterial()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
        var jwk = $$"""
            {"kty":"EC","crv":"P-256","x":"{{BinaryTextEncoding.EncodeToString(
                parameters.Q.X!,
                BinaryTextFormat.Base64UrlStrict
            )}}","y":"{{BinaryTextEncoding.EncodeToString(
                parameters.Q.Y!,
                BinaryTextFormat.Base64UrlStrict
            )}}"}
            """;

        var material = ImportJwk(Ecc(), EccProjection(), jwk, out _);

        Assert.Equal(SecretEncodings.Spki, material.SecretEncoding);
        Assert.Equal(256, material.KeySizeBits);
    }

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

        var exported = EccProjection().ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal("EC", exported.KeyType);
        Assert.Equal("P-256", Member(exported, "crv"));
        Assert.Equal(expectedX, Member(exported, "x"));
        Assert.Equal(expectedY, Member(exported, "y"));
    }

    // See ADR-1561: a JSON Web Key names a curve by its OID alone, so a key on a curve the catalog does not hold is
    // not published under the name of a curve of its size.
    [Fact]
    public void Ecc_ExportPublicKey_WhenTheCatalogDoesNotHoldTheCurve_ReturnsNull()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var secretKey = Factory.CreateEcc(Metadata, ecdsa);

        Assert.Null(EccProjection().ExportPublicKey(secretKey));
    }

    [Fact]
    public void Ecc_ImportJwk_WithWrongKeyType_IsRejected()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = $$"""
            {"kty":"RSA","n":"{{BinaryTextEncoding.EncodeToString(
                parameters.Modulus!,
                BinaryTextFormat.Base64UrlStrict
            )}}","e":"{{BinaryTextEncoding.EncodeToString(
                parameters.Exponent!,
                BinaryTextFormat.Base64UrlStrict
            )}}"}
            """;

        Assert.Throws<ArgumentException>(() => ImportJwk(Ecc(), EccProjection(), jwk, out _));
    }

    #endregion

    #region JWK x5c import

    private static X509Certificate2 CreateEccCertificate(ECDsa key) =>
        new CertificateRequest("CN=client", key, HashAlgorithmName.SHA256).CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );

    private static string EccJwk(ECDsa key, string x5cMember)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);
        var x = BinaryTextEncoding.EncodeToString(
            parameters.Q.X!,
            BinaryTextFormat.Base64UrlStrict
        );
        var y = BinaryTextEncoding.EncodeToString(
            parameters.Q.Y!,
            BinaryTextFormat.Base64UrlStrict
        );
        return $$"""{"kty":"EC","crv":"P-256","x":"{{x}}","y":"{{y}}"{{x5cMember}}}""";
    }

    private ImportedSecretKeyMaterial ImportEccJwk(string jwk, out byte[] keyMaterial) =>
        ImportJwk(Ecc(), EccProjection(), jwk, out keyMaterial);

    [Fact]
    public void Ecc_ImportJwk_WithX5c_ProducesLeafCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leaf = CreateEccCertificate(key);
        using var issuer = CreateEccCertificate(ECDsa.Create(ECCurve.NamedCurves.nistP256));
        var x5c =
            $$""","x5c":["{{BinaryTextEncoding.EncodeToString(leaf.RawData, BinaryTextFormat.Base64)}}","{{BinaryTextEncoding.EncodeToString(issuer.RawData, BinaryTextFormat.Base64)}}"]""";

        var descriptor = Ecc();
        var material = ImportEccJwk(EccJwk(key, x5c), out var keyMaterial);

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(256, material.KeySizeBits);
        Assert.Equal(leaf.RawData, keyMaterial);

        var secretKey = (AsymmetricSecretKey)
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial);
        Assert.True(secretKey.HasCertificate);
        Assert.Equal(leaf.RawData, secretKey.CertificateRawData.Value.ToArray());
    }

    [Fact]
    public void Ecc_ImportJwk_WithX5cOfAnotherKey_IsRejected()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = CreateEccCertificate(otherKey);
        var x5c =
            $$""","x5c":["{{BinaryTextEncoding.EncodeToString(other.RawData, BinaryTextFormat.Base64)}}"]""";

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportEccJwk(EccJwk(key, x5c), out _)
        );

        Assert.Contains("does not carry the JWK's public key", exception.Message);
    }

    [Theory]
    [InlineData(""","x5c":[]""")]
    [InlineData(""","x5c":"AAAA" """)]
    [InlineData(""","x5c":[42]""")]
    public void Ecc_ImportJwk_WithEmptyOrNonArrayX5c_IsRejected(string x5c)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.Throws<ArgumentException>(() => ImportEccJwk(EccJwk(key, x5c), out _));
    }

    [Theory]
    [InlineData(""","x5c":["not base64!"]""")]
    [InlineData(""","x5c":["AAAA"]""")]
    public void Ecc_ImportJwk_WithMalformedX5c_IsRejected(string x5c)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportEccJwk(EccJwk(key, x5c), out _)
        );

        Assert.Contains("malformed", exception.Message);
    }

    #endregion
}
