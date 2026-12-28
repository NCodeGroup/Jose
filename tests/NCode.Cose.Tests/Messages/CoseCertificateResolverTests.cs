// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Messages;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public sealed class CoseCertificateResolverTests : IDisposable
{
    private static IReadOnlyDictionary<CoseLabel, CoseValue> Empty { get; } =
        new Dictionary<CoseLabel, CoseValue>();

    private CoseTestCertificates Certificates { get; } = new();

    public void Dispose() => Certificates.Dispose();

    private static Dictionary<CoseLabel, CoseValue> Map(
        params (CoseLabel Label, CoseValue Value)[] entries
    )
    {
        var map = new Dictionary<CoseLabel, CoseValue>();
        foreach (var (label, value) in entries)
            map[label] = value;

        return map;
    }

    private static ParsedCoseLayer Layer(
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyDictionary<CoseLabel, CoseValue>? unprotectedHeaders = null
    ) =>
        new()
        {
            ProtectedBytes = CborMapWriter.EncodeProtected(protectedHeaders),
            Protected = protectedHeaders,
            Unprotected = unprotectedHeaders ?? Empty,
        };

    private static CoseValue Chain(params X509Certificate2[] certificates) =>
        CoseX509Headers.CreateChain(
            certificates.Select(certificate => (ReadOnlyMemory<byte>)certificate.RawData).ToList()
        );

    private static CoseValue Thumbprint(X509Certificate2 certificate) =>
        CoseX509Headers.CreateThumbprintFromHash(SHA256.HashData(certificate.RawData));

    private static SecretKey? Resolve(
        CoseTestHost host,
        ParsedCoseLayer layer,
        X509ChainPolicy policy
    )
    {
        Assert.True(host.Algorithms.TryGet(CoseAlgorithmIdentifiers.Es256, out var binding));
        return CoseCertificateResolver.Resolve(
            layer,
            binding,
            policy,
            CoseTestHost.StartTime,
            host.KeyFactory
        );
    }

    private static string FailureCode(
        CoseTestHost host,
        ParsedCoseLayer layer,
        X509ChainPolicy policy
    ) => Assert.Throws<CoseException>(() => Resolve(host, layer, policy)).FailureCode;

    private X509ChainPolicy OtherAnchor()
    {
        var policy = Certificates.CreatePolicy();
        policy.CustomTrustStore.Clear();
        policy.CustomTrustStore.Add(Certificates.SelfIssuedLeaf);
        return policy;
    }

    #region Resolve Tests

    [Fact]
    public async Task Resolve_WhenTheLayerCarriesNoChain_ReturnsNull()
    {
        await using var host = new CoseTestHost();

        var key = Resolve(host, Layer(Empty), Certificates.CreatePolicy());

        Assert.Null(key);
    }

    [Fact]
    public async Task Resolve_WhenTheChainBuildsToTheRoot_ReturnsTheLeafKey()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );

        var key = Resolve(host, layer, Certificates.CreatePolicy());

        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.Equal(Certificates.Leaf.RawData, asymmetricKey.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Resolve_WhenTheRootIsNotAnAnchor_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );

        var code = FailureCode(host, layer, OtherAnchor());

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Fact]
    public async Task Resolve_WhenTheLeafIsSelfIssued_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.X509Chain, Chain(Certificates.SelfIssuedLeaf))));

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Fact]
    public async Task Resolve_WhenTheIntermediateIsMissing_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf))));

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Fact]
    public async Task Resolve_WhenACertificateIsNotDer_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.X509Chain, CoseValue.FromByteString([0x01]))));

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.InvalidHeader, code);
    }

    [Fact]
    public async Task Resolve_WhenAnUnprotectedChainHasNoProtectedThumbprint_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Empty,
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.InvalidHeader, code);
    }

    [Fact]
    public async Task Resolve_WhenAnUnprotectedChainHasAProtectedThumbprint_ReturnsTheLeafKey()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Thumbprint, Thumbprint(Certificates.Leaf))),
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );

        var key = Resolve(host, layer, Certificates.CreatePolicy());

        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.Equal(Certificates.Leaf.RawData, asymmetricKey.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Resolve_WhenTheLeafKeyDoesNotSuitTheAlgorithm_ThrowsCertificateKeyMismatch()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map(
                (CoseHeaderLabels.X509Chain, Chain(Certificates.RsaLeaf, Certificates.Intermediate))
            )
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.CertificateKeyMismatch, code);
    }

    [Fact]
    public async Task Resolve_WhenTheChainBuilds_LeavesThePolicyUnchanged()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );
        var policy = Certificates.CreatePolicy();

        var key = Resolve(host, layer, policy);

        Assert.NotNull(key);
        Assert.Empty(policy.ExtraStore);
        Assert.True(policy.VerificationTimeIgnored);
    }

    [Fact]
    public async Task Resolve_WhenTheThumbprintNamesAnotherCertificate_ThrowsCertificateThumbprintMismatch()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map(
                (CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)),
                (CoseHeaderLabels.X509Thumbprint, Thumbprint(Certificates.RsaLeaf))
            )
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.CertificateThumbprintMismatch, code);
    }

    [Fact]
    public async Task Resolve_WhenAnUnprotectedThumbprintNamesAnotherCertificate_ThrowsCertificateThumbprintMismatch()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate))),
            Map((CoseHeaderLabels.X509Thumbprint, Thumbprint(Certificates.RsaLeaf)))
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.CertificateThumbprintMismatch, code);
    }

    [Fact]
    public async Task Resolve_WhenTheLeafHasExpired_ThrowsInvalidCertificate()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map(
                (
                    CoseHeaderLabels.X509Chain,
                    Chain(Certificates.ExpiredLeaf, Certificates.Intermediate)
                )
            )
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.InvalidCertificate, code);
    }

    [Fact]
    public async Task Resolve_WhenThePolicyNamesALaterTime_ThrowsInvalidCertificate()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );
        var policy = Certificates.CreatePolicy();
        policy.VerificationTime = CoseTestHost.StartTime.AddDays(5).UtcDateTime;
        policy.VerificationTimeIgnored = false;

        var code = FailureCode(host, layer, policy);

        Assert.Equal(CoseFailureCodes.InvalidCertificate, code);
    }

    [Fact]
    public async Task Resolve_WhenTheFactoryCannotReadTheLeafKey_ThrowsCertificateKeyMismatch()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map(
                (
                    CoseHeaderLabels.X509Chain,
                    Chain(Certificates.UnreadableKeyLeaf, Certificates.Intermediate)
                )
            )
        );
        var policy = Certificates.CreatePolicy();

        var exception = Assert.Throws<CoseException>(() => Resolve(host, layer, policy));

        Assert.Equal(CoseFailureCodes.CertificateKeyMismatch, exception.FailureCode);
        Assert.IsType<NotSupportedException>(exception.InnerException);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Resolve_WhenTheTimeIsAnEdgeOfTheLeafsValidity_AcceptsTheLeaf(bool atNotAfter)
    {
        await using var host = new CoseTestHost();
        // Without its intermediate the chain can't build, so a leaf that passes the validity check fails later, as
        // an untrusted chain.
        var layer = Layer(Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf))));
        var policy = Certificates.CreatePolicy();
        policy.VerificationTime = atNotAfter
            ? Certificates.Leaf.NotAfter
            : Certificates.Leaf.NotBefore;
        policy.VerificationTimeIgnored = false;

        var code = FailureCode(host, layer, policy);

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Resolve_WhenTheTimeIsOneTickOutsideTheLeafsValidity_ThrowsInvalidCertificate(
        bool afterNotAfter
    )
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf))));
        var policy = Certificates.CreatePolicy();
        policy.VerificationTime = afterNotAfter
            ? Certificates.Leaf.NotAfter.AddTicks(1)
            : Certificates.Leaf.NotBefore.AddTicks(-1);
        policy.VerificationTimeIgnored = false;

        var code = FailureCode(host, layer, policy);

        Assert.Equal(CoseFailureCodes.InvalidCertificate, code);
    }

    [Fact]
    public async Task Resolve_WhenTheBagHoldsTheIntermediateTheChainLacks_ReturnsTheLeafKey()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Chain, Chain(Certificates.Leaf))),
            Map((CoseHeaderLabels.X509Bag, Chain(Certificates.Intermediate)))
        );

        var key = Resolve(host, layer, Certificates.CreatePolicy());

        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.Equal(Certificates.Leaf.RawData, asymmetricKey.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Resolve_WhenAProtectedThumbprintNamesACertificateOfTheBag_ReturnsItsKey()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Thumbprint, Thumbprint(Certificates.Leaf))),
            Map((CoseHeaderLabels.X509Bag, Chain(Certificates.Intermediate, Certificates.Leaf)))
        );

        var key = Resolve(host, layer, Certificates.CreatePolicy());

        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.Equal(Certificates.Leaf.RawData, asymmetricKey.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Resolve_WhenTheBagAndTheThumbprintAreUnprotected_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Empty,
            Map(
                (CoseHeaderLabels.X509Bag, Chain(Certificates.Intermediate, Certificates.Leaf)),
                (CoseHeaderLabels.X509Thumbprint, Thumbprint(Certificates.Leaf))
            )
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.InvalidHeader, code);
    }

    [Fact]
    public async Task Resolve_WhenTheBagHasNoThumbprint_ReturnsNull()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Bag, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );

        var key = Resolve(host, layer, Certificates.CreatePolicy());

        Assert.Null(key);
    }

    [Fact]
    public async Task Resolve_WhenTheThumbprintNamesNoCertificateOfTheBag_ThrowsCertificateThumbprintMismatch()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map((CoseHeaderLabels.X509Thumbprint, Thumbprint(Certificates.RsaLeaf))),
            Map((CoseHeaderLabels.X509Bag, Chain(Certificates.Leaf, Certificates.Intermediate)))
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.CertificateThumbprintMismatch, code);
    }

    [Fact]
    public async Task Resolve_WhenTheLeafsKeyUsageExcludesSignatures_ThrowsCertificateKeyMismatch()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(
            Map(
                (
                    CoseHeaderLabels.X509Chain,
                    Chain(Certificates.NonRepudiationLeaf, Certificates.Intermediate)
                )
            )
        );

        var code = FailureCode(host, layer, Certificates.CreatePolicy());

        Assert.Equal(CoseFailureCodes.CertificateKeyMismatch, code);
    }

    #endregion
}
