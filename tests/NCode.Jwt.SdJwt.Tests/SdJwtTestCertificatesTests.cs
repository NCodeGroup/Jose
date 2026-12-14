// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests;

public sealed class SdJwtTestCertificatesTests : IDisposable
{
    private SdJwtTestCertificates Certificates { get; } = new();

    /// <inheritdoc />
    public void Dispose() => Certificates.Dispose();

    /// <summary>
    /// Determines whether a certificate builds to the root with the intermediate's help, at the start time, checking no
    /// revocation.
    /// </summary>
    /// <param name="leaf">The certificate.</param>
    /// <returns><c>true</c> when the chain builds; otherwise, <c>false</c>.</returns>
    private bool BuildsToTheRoot(X509Certificate2 leaf)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(Certificates.Root);
        chain.ChainPolicy.ExtraStore.Add(Certificates.Intermediate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = SdJwtTestHost.StartTime.UtcDateTime;
        return chain.Build(leaf);
    }

    #region Leaf Property Tests

    [Fact]
    public void Leaf_Always_BuildsToTheRoot()
    {
        Assert.True(BuildsToTheRoot(Certificates.Leaf));
    }

    #endregion

    #region ExpiredLeaf Property Tests

    [Fact]
    public void ExpiredLeaf_Always_DoesNotBuild()
    {
        Assert.False(BuildsToTheRoot(Certificates.ExpiredLeaf));
    }

    #endregion

    #region SelfIssuedLeaf Property Tests

    [Fact]
    public void SelfIssuedLeaf_Always_DoesNotBuild()
    {
        Assert.False(BuildsToTheRoot(Certificates.SelfIssuedLeaf));
    }

    #endregion

    #region CreateSigningKey Tests

    [Fact]
    public async Task CreateSigningKey_Leaf_CarriesItsCertificateAndTwoIssuers()
    {
        await using var host = new SdJwtTestHost();
        var factory = host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();

        var key = Certificates.CreateSigningKey(factory, Certificates.Leaf);

        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.Equal(Certificates.Leaf.RawData, asymmetricKey.CertificateRawData?.ToArray());
        Assert.Equal(2, asymmetricKey.IssuerCertificatesRawData.Count);
    }

    #endregion
}
