// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1677 decision 4.
public sealed class X509ChainTestCertificatesTests : IDisposable
{
    /// <summary>
    /// Gets the test certificate authority under test.
    /// </summary>
    private X509ChainTestCertificates Certificates { get; } = new();

    /// <inheritdoc />
    public void Dispose() => Certificates.Dispose();

    /// <summary>
    /// Determines whether a certificate builds to the root with the intermediate's help, at the fake clock's time,
    /// checking no revocation.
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
        chain.ChainPolicy.VerificationTime = ValidationContexts.UtcNow.UtcDateTime;
        return chain.Build(leaf);
    }

    #region Leaf Property Tests

    /// <summary>
    /// Verifies that the end-entity certificate builds to the root.
    /// </summary>
    [Fact]
    public void Leaf_Always_BuildsToTheRoot()
    {
        Assert.True(BuildsToTheRoot(Certificates.Leaf));
    }

    #endregion

    #region ExpiredLeaf Property Tests

    /// <summary>
    /// Verifies that the expired end-entity certificate builds to no anchor.
    /// </summary>
    [Fact]
    public void ExpiredLeaf_Always_DoesNotBuild()
    {
        Assert.False(BuildsToTheRoot(Certificates.ExpiredLeaf));
    }

    #endregion

    #region SelfIssuedLeaf Property Tests

    /// <summary>
    /// Verifies that the self-issued certificate builds to no anchor.
    /// </summary>
    [Fact]
    public void SelfIssuedLeaf_Always_DoesNotBuild()
    {
        Assert.False(BuildsToTheRoot(Certificates.SelfIssuedLeaf));
    }

    #endregion

    #region CreateSigningKey Tests

    /// <summary>
    /// Verifies that a signing key carries its certificate and both issuers' certificates.
    /// </summary>
    [Fact]
    public async Task CreateSigningKey_Leaf_CarriesItsCertificateAndTwoIssuers()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var factory = provider.GetRequiredService<ISecretKeyFactory>();

        var key = Certificates.CreateSigningKey(factory, Certificates.Leaf);

        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(key);
        Assert.Equal(Certificates.Leaf.RawData, asymmetricKey.CertificateRawData?.ToArray());
        Assert.Equal(2, asymmetricKey.IssuerCertificatesRawData.Count);
    }

    #endregion

    #region ToX5c Tests

    /// <summary>
    /// Verifies that each certificate becomes the base64 of its DER, in order.
    /// </summary>
    [Fact]
    public void ToX5c_LeafAndIntermediate_EncodesEachAsBase64Der()
    {
        var x5c = X509ChainTestCertificates.ToX5c(Certificates.Leaf, Certificates.Intermediate);

        string[] expected =
        [
            BinaryTextEncoding.EncodeToString(Certificates.Leaf.RawData, BinaryTextFormat.Base64),
            BinaryTextEncoding.EncodeToString(
                Certificates.Intermediate.RawData,
                BinaryTextFormat.Base64
            ),
        ];
        Assert.Equal(expected, x5c);
    }

    #endregion

    #region SignAsync Tests

    /// <summary>
    /// Verifies that the signed JWT carries the <c>x5c</c> it was given and names <c>ES256</c>.
    /// </summary>
    [Fact]
    public async Task SignAsync_WithX5c_CarriesItInTheProtectedHeader()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var factory = provider.GetRequiredService<ISecretKeyFactory>();
        var signingKey = Certificates.CreateSigningKey(factory, Certificates.Leaf);
        var headers = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.X5c] = X509ChainTestCertificates.ToX5c(Certificates.Leaf),
        };

        var jwt = await X509ChainTestCertificates.SignAsync(
            provider,
            signingKey,
            headers,
            """{"sub":"alice"}""",
            CancellationToken.None
        );

        var token = provider.GetRequiredService<IJoseSerializer>().Parse(jwt);
        Assert.Equal(
            AlgorithmNames.DigitalSignature.EcdsaSha256,
            token.Header.GetProperty(JoseClaimNames.Header.Alg).GetString()
        );
        var x5c = token.Header.GetProperty(JoseClaimNames.Header.X5c);
        Assert.Equal(JsonValueKind.Array, x5c.ValueKind);
        Assert.Equal(1, x5c.GetArrayLength());
    }

    #endregion
}
