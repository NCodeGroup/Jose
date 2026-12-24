// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.JsonWebKeys;

// ML-DSA's certificate members are [Experimental] (SYSLIB5006); see ADR-1118. The suppression spans the test class,
// which names them throughout, and ends after it.
#pragma warning disable SYSLIB5006

/// <summary>
/// Tests the read of an <c>AKP</c> JSON Web Key by <see cref="AkpJsonWebKeyProjection"/>, with and without the leaf
/// certificate of its <c>x5c</c>. The tests are reported as skipped where the platform lacks ML-DSA.
/// </summary>
// See ADR-1592 decision 4.
public class AkpJsonWebKeyProjectionTests : BaseTests
{
    /// <summary>
    /// Gets the metadata of each key a test imports.
    /// </summary>
    private static KeyMetadata Metadata { get; } = new() { KeyId = "kid-akp" };

    /// <summary>
    /// Returns the ML-DSA parameter set that <paramref name="name"/> names.
    /// </summary>
    private static MLDsaAlgorithm Resolve(string name) =>
        name switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };

    /// <summary>
    /// Returns a self-signed certificate of <paramref name="key"/>.
    /// </summary>
    private static X509Certificate2 CreateCertificate(MLDsa key) =>
        new CertificateRequest("CN=client", key).CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );

    /// <summary>
    /// Returns the <c>x5c</c> member, with its leading comma, that holds <paramref name="certificate"/> alone.
    /// </summary>
    private static string X5c(X509Certificate2 certificate) =>
        $$""","x5c":["{{BinaryTextEncoding.EncodeToString(certificate.RawData, BinaryTextFormat.Base64)}}"]""";

    /// <summary>
    /// Returns the public <c>AKP</c> JSON Web Key of <paramref name="key"/>, followed by <paramref name="x5cMember"/>,
    /// such as <see cref="string.Empty"/> for no <c>x5c</c>.
    /// </summary>
    private static string AkpJwk(MLDsa key, string x5cMember)
    {
        var pub = BinaryTextEncoding.EncodeToString(
            key.ExportMLDsaPublicKey(),
            BinaryTextFormat.Base64UrlStrict
        );
        return $$"""{"kty":"AKP","alg":"{{key.Algorithm.Name}}","pub":"{{pub}}"{{x5cMember}}}""";
    }

    /// <summary>
    /// Reads <paramref name="jwk"/> through the projection and imports what it returns through the AKP key type's
    /// descriptor.
    /// </summary>
    private static AkpSecretKey ImportJwk(string jwk)
    {
        var descriptor = GetKeyTypeDescriptor(SecretKeyTypes.Akp);
        var parameters = new AkpJsonWebKeyProjection().ReadPublicKey(JsonElement.Parse(jwk));
        var keyMaterial = BufferFactory.CreateArrayBufferWriter();
        var imported = descriptor.ImportPublicKeyMaterial(parameters, ref keyMaterial);
        var secretKey = descriptor.DeserializeKeyMaterial(
            Metadata,
            imported.SecretEncoding,
            keyMaterial.WrittenSpan
        );
        return Assert.IsType<AkpSecretKey>(secretKey, exactMatch: false);
    }

    #region ReadPublicKey Tests

    /// <summary>
    /// An <c>x5c</c> whose leaf carries the key's <c>pub</c> imports as a key whose certificate is that leaf.
    /// </summary>
    [MlDsaTheory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void ReadPublicKey_WhenX5cLeafCarriesPub_ImportsAKeyWithThatCertificate(string name)
    {
        using var key = MLDsa.GenerateKey(Resolve(name));
        using var leaf = CreateCertificate(key);

        var secretKey = ImportJwk(AkpJwk(key, X5c(leaf)));

        Assert.True(secretKey.HasCertificate);
        Assert.Equal(leaf.RawData, secretKey.CertificateRawData?.ToArray());
        Assert.Equal(name, secretKey.AlgorithmName);
    }

    /// <summary>
    /// An <c>x5c</c> whose leaf carries another key than the key's <c>pub</c> is refused.
    /// </summary>
    [MlDsaTheory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void ReadPublicKey_WhenX5cLeafCarriesAnotherKey_IsRejected(string name)
    {
        using var key = MLDsa.GenerateKey(Resolve(name));
        using var otherKey = MLDsa.GenerateKey(Resolve(name));
        using var other = CreateCertificate(otherKey);

        var exception = Assert.Throws<ArgumentException>(() => ImportJwk(AkpJwk(key, X5c(other))));

        Assert.Contains("does not carry the JWK's public key", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    /// <summary>
    /// A key without <c>x5c</c> imports as a key without a certificate.
    /// </summary>
    [MlDsaTheory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void ReadPublicKey_WhenNoX5c_ImportsAKeyWithoutACertificate(string name)
    {
        using var key = MLDsa.GenerateKey(Resolve(name));

        var secretKey = ImportJwk(AkpJwk(key, string.Empty));

        Assert.False(secretKey.HasCertificate);
        Assert.Equal(name, secretKey.AlgorithmName);
    }

    /// <summary>
    /// An <c>x5c</c> whose leaf is not a certificate is refused.
    /// </summary>
    [MlDsaTheory]
    [InlineData(""","x5c":["not base64!"]""")]
    [InlineData(""","x5c":["AAAA"]""")]
    public void ReadPublicKey_WhenX5cLeafIsMalformed_IsRejected(string x5c)
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);

        var exception = Assert.Throws<ArgumentException>(() => ImportJwk(AkpJwk(key, x5c)));

        Assert.Contains("malformed", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    /// <summary>
    /// An <c>alg</c> that names no ML-DSA parameter set, compared case-sensitively, or no <c>alg</c> at all, is
    /// refused before the key is read, on every platform.
    /// </summary>
    [Theory]
    [InlineData(",\"alg\":\"ML-DSA-99\"")]
    [InlineData(",\"alg\":\"ml-dsa-65\"")]
    [InlineData(",\"alg\":\"RS256\"")]
    [InlineData("")]
    public void ReadPublicKey_WhenAlgNamesNoParameterSet_IsRejected(string algMember)
    {
        var jwk = $$"""{"kty":"AKP"{{algMember}},"pub":"AAAA"}""";

        var exception = Assert.Throws<ArgumentException>(() =>
            new AkpJsonWebKeyProjection().ReadPublicKey(JsonElement.Parse(jwk))
        );

        Assert.Contains("unsupported or missing 'alg'", exception.Message);
        Assert.Equal("element", exception.ParamName);
    }

    #endregion

    #region ExportPublicKey Tests

    /// <summary>
    /// A key that carries a certificate exports its <c>x5c</c> and <c>x5t#S256</c>; see ADR-1714.
    /// </summary>
    [MlDsaTheory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void ExportPublicKey_WhenKeyCarriesACertificate_WritesX5cAndX5tS256(string name)
    {
        using var key = MLDsa.GenerateKey(Resolve(name));
        using var leaf = CreateCertificate(key);
        var secretKey = ImportJwk(AkpJwk(key, X5c(leaf)));

        var exported = new AkpJsonWebKeyProjection().ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        string[] expectedChain =
        [
            BinaryTextEncoding.EncodeToString(leaf.RawData, BinaryTextFormat.Base64),
        ];
        Assert.Equal(expectedChain, exported.X509CertificateChain);
        Assert.Equal(
            BinaryTextEncoding.EncodeToString(
                SHA256.HashData(leaf.RawData),
                BinaryTextFormat.Base64UrlStrict
            ),
            exported.X509CertificateSha256Thumbprint
        );
    }

    #endregion
}
#pragma warning restore SYSLIB5006
