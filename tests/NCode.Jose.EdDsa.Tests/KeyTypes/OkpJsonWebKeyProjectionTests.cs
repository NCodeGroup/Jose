// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Secrets.Keys;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.KeyTypes;

// See ADR-1714.
public sealed class OkpJsonWebKeyProjectionTests
{
    private static KeyMetadata Metadata { get; } = new() { KeyId = "kid-okp" };

    // The OKP key never checks its certificate's key, so any certificate's DER stands in for one.
    private static byte[] CreateCertificateRawData()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=okp", ecdsa, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        return certificate.RawData;
    }

    #region ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_WhenKeyCarriesACertificate_WritesX5cAndX5tS256()
    {
        var certificate = CreateCertificateRawData();
        var secretKey = new CertificateOkpSecretKey(Metadata, certificate);

        var exported = new OkpJsonWebKeyProjection().ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        string[] expectedChain =
        [
            BinaryTextEncoding.EncodeToString(certificate, BinaryTextFormat.Base64),
        ];
        Assert.Equal(expectedChain, exported.X509CertificateChain);
        Assert.Equal(
            BinaryTextEncoding.EncodeToString(
                SHA256.HashData(certificate),
                BinaryTextFormat.Base64UrlStrict
            ),
            exported.X509CertificateSha256Thumbprint
        );
    }

    [Fact]
    public void ExportPublicKey_WhenKeyHasNoCertificate_WritesNoX5cOrX5tS256()
    {
        var secretKey = new CertificateOkpSecretKey(Metadata, certificate: null);

        var exported = new OkpJsonWebKeyProjection().ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.Null(exported.X509CertificateChain);
        Assert.Null(exported.X509CertificateSha256Thumbprint);
    }

    #endregion

    // An Ed25519 key that holds an all-zero public key and the certificate a test gives it.
    private sealed class CertificateOkpSecretKey(
        KeyMetadata metadata,
        ReadOnlyMemory<byte>? certificate
    ) : OkpSecretKey(metadata, "Ed25519", 256, new byte[32], certificate)
    {
        public override bool HasPrivateKey => false;

        public override void ExportPrivateKey<TWriter>(ref TWriter destination) =>
            throw new NotSupportedException();
    }
}
