// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests;

public sealed class CoseTestCertificatesTests : IDisposable
{
    private CoseTestCertificates Certificates { get; } = new();

    public void Dispose() => Certificates.Dispose();

    #region Leaf Property Tests

    [Fact]
    public void Leaf_WhenBuiltWithTheIntermediateUnderThePolicy_ChainsToTheRoot()
    {
        var policy = Certificates.CreatePolicy();
        policy.VerificationTime = CoseTestHost.StartTime.UtcDateTime;
        policy.ExtraStore.Add(Certificates.Intermediate);

        using var chain = new X509Chain { ChainPolicy = policy };
        var built = chain.Build(Certificates.Leaf);

        Assert.True(built);
        Assert.Equal(3, chain.ChainElements.Count);
    }

    #endregion

    #region UnreadableKeyLeaf Property Tests

    [Fact]
    public void UnreadableKeyLeaf_WhenRead_NamesTheIntermediateAndAnUnknownKeyAlgorithm()
    {
        var leaf = Certificates.UnreadableKeyLeaf;

        Assert.Equal(Certificates.Intermediate.SubjectName.Name, leaf.IssuerName.Name);
        Assert.Equal("1.2.3.4", leaf.PublicKey.Oid.Value);
    }

    #endregion

    #region NonRepudiationLeaf Property Tests

    [Fact]
    public void NonRepudiationLeaf_WhenRead_AllowsNonRepudiationAlone()
    {
        var leaf = Certificates.NonRepudiationLeaf;

        var keyUsage = Assert.Single(leaf.Extensions.OfType<X509KeyUsageExtension>());
        Assert.Equal(X509KeyUsageFlags.NonRepudiation, keyUsage.KeyUsages);
        Assert.True(keyUsage.Critical);
        Assert.True(leaf.HasPrivateKey);
    }

    #endregion

    #region CreateSigningKey Tests

    [Fact]
    public async Task CreateSigningKey_WhenGivenTheLeaf_CarriesTheIntermediateAndTheRoot()
    {
        await using var host = new CoseTestHost();

        var key = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);

        var asymmetric = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.True(asymmetric.HasPrivateKey);
        Assert.Equal(Certificates.Leaf.RawData, asymmetric.CertificateRawData?.ToArray());
        Assert.Equal(2, asymmetric.IssuerCertificatesRawData.Count);
    }

    #endregion
}
