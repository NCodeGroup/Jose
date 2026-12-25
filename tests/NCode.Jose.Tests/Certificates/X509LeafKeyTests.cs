// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Jose.Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Certificates;

/// <summary>
/// Tests the <see cref="X509LeafKey"/> class.
/// </summary>
public class X509LeafKeyTests : BaseTests
{
    /// <summary>
    /// Creates a self-signed P-256 certificate, valid from a day ago to a day from now.
    /// </summary>
    /// <returns>The certificate.</returns>
    private static X509Certificate2 CreateCertificate()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=leaf", ecdsa, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    #region TryCreate Tests

    [Fact]
    public void TryCreate_WhenTheFactoryReadsTheKey_ReturnsTheKey()
    {
        using var leaf = CreateCertificate();

        var created = X509LeafKey.TryCreate(SecretKeyFactory, leaf, out var key, out var exception);

        Assert.True(created);
        var asymmetric = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.True(asymmetric.HasCertificate);
        Assert.Null(exception);
    }

    public static TheoryData<Exception> ReadFailures =>
        new()
        {
            new ArgumentException("bad"),
            new CryptographicException("bad"),
            new NotSupportedException("bad"),
        };

    [Theory]
    [MemberData(nameof(ReadFailures))]
    public void TryCreate_WhenTheFactoryCannotReadTheKey_ReturnsTheException(Exception failure)
    {
        using var leaf = CreateCertificate();
        var mockFactory = CreateStrictMock<ISecretKeyFactory>();
        mockFactory.Setup(factory => factory.Create(It.IsAny<KeyMetadata>(), leaf)).Throws(failure);

        var created = X509LeafKey.TryCreate(
            mockFactory.Object,
            leaf,
            out var key,
            out var exception
        );

        Assert.False(created);
        Assert.Null(key);
        Assert.Same(failure, exception);
    }

    [Fact]
    public void TryCreate_WhenTheFactoryThrowsAnotherException_Throws()
    {
        using var leaf = CreateCertificate();
        var mockFactory = CreateStrictMock<ISecretKeyFactory>();
        mockFactory
            .Setup(factory => factory.Create(It.IsAny<KeyMetadata>(), leaf))
            .Throws(new InvalidOperationException("bad"));

        Assert.Throws<InvalidOperationException>(() =>
            X509LeafKey.TryCreate(mockFactory.Object, leaf, out _, out _)
        );
    }

    [Fact]
    public void TryCreate_WhenTheFactoryIsNull_ThrowsForKeyFactory()
    {
        using var leaf = CreateCertificate();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            X509LeafKey.TryCreate(null!, leaf, out _, out _)
        );

        Assert.Equal("keyFactory", exception.ParamName);
    }

    [Fact]
    public void TryCreate_WhenTheLeafIsNull_ThrowsForLeaf()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            X509LeafKey.TryCreate(SecretKeyFactory, null!, out _, out _)
        );

        Assert.Equal("leaf", exception.ParamName);
    }

    #endregion
}
