// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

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

    private static ISecretKeyTypeDescriptor Rsa() => GetKeyTypeDescriptor(SecretKeyTypes.Rsa);

    private static ISecretKeyTypeDescriptor Ecc() => GetKeyTypeDescriptor(SecretKeyTypes.Ecc);

    private static RsaJsonWebKeyProjection RsaProjection() => new();

    private static EccJsonWebKeyProjection EccProjection() => new(EccCurveCatalog);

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

    private static ImportedSecretKeyMaterial ImportEccJwk(string jwk, out byte[] keyMaterial) =>
        ImportJwk(Ecc(), EccProjection(), jwk, out keyMaterial);

    #region ReadPublicKey Tests

    [Fact]
    public void ReadPublicKey_WhenRsaJwk_ProducesSpkiMaterial()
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
    public void ReadPublicKey_WhenRsaJwkHasPrivateComponent_IsRejected()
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

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportJwk(Rsa(), RsaProjection(), jwk, out _)
        );

        Assert.Contains("Importing private key material is not supported", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    [Fact]
    public void ReadPublicKey_WhenRsaJwkHasPrivatePrimeButNoPrivateExponent_IsRejected()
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

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportJwk(Rsa(), RsaProjection(), jwk, out _)
        );

        Assert.Contains("Importing private key material is not supported", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    // An empty 'n' or 'e', or one of zero octets alone, holds zero, which no RSA key has. .NET's RSA import throws
    // IndexOutOfRangeException for an empty 'n' or 'e' on Linux and for a zero 'e' on Windows, so the projection
    // refuses each before the import, with the same ArgumentException on every platform.
    [Theory]
    [InlineData("n", "")]
    [InlineData("n", "AA")]
    [InlineData("e", "")]
    [InlineData("e", "AAAA")]
    public void ReadPublicKey_WhenRsaJwkMemberIsZero_IsRejected(string memberName, string value)
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        Assert.NotNull(parameters.Modulus);
        Assert.NotNull(parameters.Exponent);
        var modulus =
            memberName == "n"
                ? value
                : BinaryTextEncoding.EncodeToString(
                    parameters.Modulus,
                    BinaryTextFormat.Base64UrlStrict
                );
        var exponent =
            memberName == "e"
                ? value
                : BinaryTextEncoding.EncodeToString(
                    parameters.Exponent,
                    BinaryTextFormat.Base64UrlStrict
                );
        var jwk = $$"""{"kty":"RSA","n":"{{modulus}}","e":"{{exponent}}"}""";

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportJwk(Rsa(), RsaProjection(), jwk, out _)
        );

        Assert.Equal(
            $"The supplied RSA JWK's '{memberName}' member must be a positive integer.",
            exception.Message
        );
    }

    [Fact]
    public void ReadPublicKey_WhenEcJwk_ProducesSpkiMaterial()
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
    public void ReadPublicKey_WhenEcProjectionReadsAnRsaJwk_IsRejected()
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

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportJwk(Ecc(), EccProjection(), jwk, out _)
        );

        Assert.Contains("does not match the expected 'EC'", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    [Fact]
    public void ReadPublicKey_WhenEcJwkHasX5c_ProducesLeafCertificate()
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
    public void ReadPublicKey_WhenEcJwkHasX5cOfAnotherKey_IsRejected()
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
        Assert.Equal("element", exception.ParamName);
    }

    [Theory]
    [InlineData(""","x5c":[]""")]
    [InlineData(""","x5c":"AAAA" """)]
    [InlineData(""","x5c":[42]""")]
    public void ReadPublicKey_WhenEcJwkHasEmptyOrNonArrayX5c_IsRejected(string x5c)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportEccJwk(EccJwk(key, x5c), out _)
        );

        Assert.Contains("must be a non-empty array", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    [Theory]
    [InlineData(""","x5c":["not base64!"]""")]
    [InlineData(""","x5c":["AAAA"]""")]
    public void ReadPublicKey_WhenEcJwkHasMalformedX5c_IsRejected(string x5c)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var exception = Assert.Throws<ArgumentException>(() =>
            ImportEccJwk(EccJwk(key, x5c), out _)
        );

        Assert.Contains("malformed", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    #endregion

    #region ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_WhenRsaKeyWasImported_RoundTripsPublicKey()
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
    public void ExportPublicKey_WhenRsaKeyHasMetadata_WritesKidUseAndAlg()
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

    [Fact]
    public void ExportPublicKey_WhenEcKeyWasImported_RoundTripsPublicKey()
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
    public void ExportPublicKey_WhenTheCatalogDoesNotHoldTheCurve_ReturnsNull()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var secretKey = SecretKeyFactory.CreateEcc(Metadata, ecdsa);

        Assert.Null(EccProjection().ExportPublicKey(secretKey));
    }

    // Returns an EC key whose certificate chain is a P-256 leaf and the self-signed root that issued it.
    private static AsymmetricSecretKey CreateEccKeyWithChain(
        out byte[] leafRawData,
        out byte[] rootRawData
    )
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(2));
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=leaf", leafKey, HashAlgorithmName.SHA256);
        using var issued = leafRequest.Create(
            rootWithKey,
            now.AddDays(-1),
            now.AddDays(1),
            RandomNumberGenerator.GetBytes(8)
        );
        using var leaf = issued.CopyWithPrivateKey(leafKey);
        using var root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);

        leafRawData = leaf.RawData;
        rootRawData = root.RawData;
        return SecretKeyFactory.Create(Metadata, new X509Certificate2Collection { leaf, root });
    }

    // See ADR-1714.
    [Fact]
    public void ExportPublicKey_WhenEcKeyCarriesACertificateChain_WritesX5cAndX5tS256()
    {
        var secretKey = CreateEccKeyWithChain(out var leafRawData, out var rootRawData);

        var exported = EccProjection().ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        string[] expectedChain =
        [
            BinaryTextEncoding.EncodeToString(leafRawData, BinaryTextFormat.Base64),
            BinaryTextEncoding.EncodeToString(rootRawData, BinaryTextFormat.Base64),
        ];
        Assert.Equal(expectedChain, exported.X509CertificateChain);
        Assert.Equal(
            BinaryTextEncoding.EncodeToString(
                SHA256.HashData(leafRawData),
                BinaryTextFormat.Base64UrlStrict
            ),
            exported.X509CertificateSha256Thumbprint
        );
    }

    [Fact]
    public void ExportPublicKey_WhenKeyHasNoCertificate_WritesNoX5cOrX5tS256()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = SecretKeyFactory.CreateEcc(Metadata, ecdsa);

        var exported = EccProjection().ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.Null(exported.X509CertificateChain);
        Assert.Null(exported.X509CertificateSha256Thumbprint);
    }

    // A published JWKS reads back to a key with the same certificate: the read side keeps the x5c leaf.
    [Fact]
    public void ExportPublicKey_WhenTheExportedJwkIsReadBack_KeepsTheLeafCertificate()
    {
        var secretKey = CreateEccKeyWithChain(out var leafRawData, out _);
        var exported = EccProjection().ExportPublicKey(secretKey);
        Assert.NotNull(exported);

        var descriptor = Ecc();
        var material = ImportEccJwk(exported.ToJsonString(), out var keyMaterial);
        var imported = Assert.IsType<AsymmetricSecretKey>(
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial),
            exactMatch: false
        );

        Assert.True(imported.HasCertificate);
        Assert.Equal(leafRawData, imported.CertificateRawData?.ToArray());
    }

    #endregion
}
