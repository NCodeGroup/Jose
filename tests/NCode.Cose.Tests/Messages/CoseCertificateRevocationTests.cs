// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves that the caller's revocation mode reaches the chain build: a message whose end-entity certificate the
/// authority's revocation list revokes is refused, and one it doesn't revoke verifies.
/// </summary>
public sealed class CoseCertificateRevocationTests : IDisposable
{
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    private CoseRevocationAuthority Authority { get; } = new();

    public void Dispose() => Authority.Dispose();

    private async ValueTask<byte[]> SignAsync(
        CoseTestHost host,
        X509Certificate2 leaf,
        CancellationToken cancellationToken
    )
    {
        var key = Authority.CreateSigningKey(host.KeyFactory, leaf);
        return await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(key, CoseAlgorithms.Es256),
            new CoseEncodingParameters
            {
                CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
            },
            cancellationToken
        );
    }

    private CoseVerificationParameters Trusting() =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [],
            CertificateChainPolicy = Authority.CreatePolicy(),
        };

    #region Verify Tests

    [Fact]
    public async Task Verify_WhenTheListDoesNotRevokeTheLeaf_ReturnsTheContentAndTheLeafKey()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, Authority.Leaf, CancellationToken.None);

        var verified = host.Serializer.Verify(message, Trusting());

        Assert.Equal(Content, verified.Content.ToArray());
        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(verified.Key);
        Assert.Equal(Authority.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Verify_WhenTheListRevokesTheLeaf_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, Authority.RevokedLeaf, CancellationToken.None);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(message, Trusting())
        );

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, exception.FailureCode);
    }

    #endregion
}
