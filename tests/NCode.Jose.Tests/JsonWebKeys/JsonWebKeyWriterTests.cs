// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.JsonWebKeys;

/// <summary>
/// Tests the <see cref="JsonWebKeyWriter"/> class.
/// </summary>
// See ADR-1592 and ADR-1714.
public class JsonWebKeyWriterTests : BaseTests
{
    /// <summary>
    /// Gets the metadata of the keys in the tests, with every member set.
    /// </summary>
    private static KeyMetadata Metadata { get; } =
        new()
        {
            KeyId = "kid-1",
            Use = "sig",
            Algorithm = "ES256",
        };

    /// <summary>
    /// Creates a P-256 key with the metadata, which carries no certificate.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <returns>The key.</returns>
    private static AsymmetricSecretKey CreateEccKey(KeyMetadata metadata)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return SecretKeyFactory.CreateEcc(metadata, ecdsa);
    }

    #region AddKeyMetadata Tests

    [Fact]
    public void AddKeyMetadata_WhenTheMetadataHasEveryMember_WritesKidUseAndAlg()
    {
        var key = CreateEccKey(Metadata);
        var jwk = new JsonObject();

        JsonWebKeyWriter.AddKeyMetadata(jwk, key);

        Assert.Equal("kid-1", jwk[JsonWebKeyParameterNames.KeyId]?.GetValue<string>());
        Assert.Equal("sig", jwk[JsonWebKeyParameterNames.PublicKeyUse]?.GetValue<string>());
        Assert.Equal("ES256", jwk[JsonWebKeyParameterNames.Algorithm]?.GetValue<string>());
    }

    [Fact]
    public void AddKeyMetadata_WhenTheMetadataHasNoMember_WritesNone()
    {
        var key = CreateEccKey(new KeyMetadata());
        var jwk = new JsonObject();

        JsonWebKeyWriter.AddKeyMetadata(jwk, key);

        Assert.Empty(jwk);
    }

    [Fact]
    public void AddKeyMetadata_WhenTheJwkHasAnAlg_KeepsIt()
    {
        var key = CreateEccKey(Metadata);
        var jwk = new JsonObject { [JsonWebKeyParameterNames.Algorithm] = "ML-DSA-44" };

        JsonWebKeyWriter.AddKeyMetadata(jwk, key);

        Assert.Equal("ML-DSA-44", jwk[JsonWebKeyParameterNames.Algorithm]?.GetValue<string>());
        Assert.Equal("kid-1", jwk[JsonWebKeyParameterNames.KeyId]?.GetValue<string>());
    }

    [Fact]
    public void AddKeyMetadata_WhenTheJwkIsNull_ThrowsForJwk()
    {
        var key = CreateEccKey(Metadata);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            JsonWebKeyWriter.AddKeyMetadata(null!, key)
        );

        Assert.Equal("jwk", exception.ParamName);
    }

    [Fact]
    public void AddKeyMetadata_WhenTheKeyIsNull_ThrowsForKey()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            JsonWebKeyWriter.AddKeyMetadata(new JsonObject(), null!)
        );

        Assert.Equal("key", exception.ParamName);
    }

    #endregion

    #region AddCertificate Tests

    [Fact]
    public void AddCertificate_WhenTheKeyCarriesACertificate_WritesX5cAndX5tS256()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=leaf", ecdsa, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        var key = SecretKeyFactory.Create(Metadata, certificate);
        var jwk = new JsonObject();

        JsonWebKeyWriter.AddCertificate(jwk, key);

        var chain = Assert.IsType<JsonArray>(jwk[JsonWebKeyParameterNames.X509CertificateChain]);
        var leaf = Assert.Single(chain);
        var expectedLeaf = BinaryTextEncoding.EncodeToString(
            certificate.RawData,
            BinaryTextFormat.Base64
        );
        Assert.Equal(expectedLeaf, leaf?.GetValue<string>());
        var expectedHash = SHA256.HashData(certificate.RawData);
        Assert.Equal(
            BinaryTextEncoding.EncodeToString(expectedHash, BinaryTextFormat.Base64UrlStrict),
            jwk[JsonWebKeyParameterNames.X509CertificateSha256Thumbprint]?.GetValue<string>()
        );
    }

    [Fact]
    public void AddCertificate_WhenTheKeyCarriesNoCertificate_WritesNeither()
    {
        var key = CreateEccKey(Metadata);
        var jwk = new JsonObject();

        JsonWebKeyWriter.AddCertificate(jwk, key);

        Assert.Empty(jwk);
    }

    [Fact]
    public void AddCertificate_WhenTheJwkIsNull_ThrowsForJwk()
    {
        var key = CreateEccKey(Metadata);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            JsonWebKeyWriter.AddCertificate(null!, key)
        );

        Assert.Equal("jwk", exception.ParamName);
    }

    [Fact]
    public void AddCertificate_WhenTheKeyIsNull_ThrowsForKey()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            JsonWebKeyWriter.AddCertificate(new JsonObject(), null!)
        );

        Assert.Equal("key", exception.ParamName);
    }

    #endregion
}
