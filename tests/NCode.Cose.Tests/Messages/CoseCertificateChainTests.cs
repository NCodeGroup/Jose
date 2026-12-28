// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Cose.Messages;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public sealed class CoseCertificateChainTests : IDisposable
{
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    private static CoseEncodingParameters ChainEncodingParameters { get; } =
        new() { CertificateHeaders = CoseCertificateHeaders.ProtectedChain };

    private CoseTestCertificates Certificates { get; } = new();

    public void Dispose() => Certificates.Dispose();

    private async ValueTask<byte[]> SignAsync(
        CoseTestHost host,
        X509Certificate2 leaf,
        CoseCertificateHeaders certificateHeaders,
        CancellationToken cancellationToken
    )
    {
        var key = Certificates.CreateSigningKey(host.KeyFactory, leaf);
        return await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(key, CoseAlgorithms.Es256),
            new CoseEncodingParameters { CertificateHeaders = certificateHeaders },
            cancellationToken
        );
    }

    private static byte[][] Chain(CoseValue value) =>
        CoseX509Headers.ReadChain(value).Select(certificate => certificate.ToArray()).ToArray();

    private static byte[] Encoded(CoseValue value) => value.EncodedValue.ToArray();

    private static CoseVerificationParameters Trusting(
        X509ChainPolicy policy,
        params SecretKey[] keys
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = keys,
            CertificateChainPolicy = policy,
        };

    private X509ChainPolicy OtherAnchor()
    {
        var policy = Certificates.CreatePolicy();
        policy.CustomTrustStore.Clear();
        policy.CustomTrustStore.Add(Certificates.SelfIssuedLeaf);
        return policy;
    }

    private async ValueTask<byte[]> SignWithSignerAsync(
        CoseTestHost host,
        CancellationToken cancellationToken
    )
    {
        var key = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);
        var signer = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256))
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
        };
        return await host.Serializer.EncodeSignAsync(
            Content,
            [signer],
            new CoseEncodingParameters(),
            cancellationToken
        );
    }

    private static string FailureCode(Action action) =>
        Assert.Throws<CoseException>(action).FailureCode;

    #region EncodeSign1Async Tests

    [Fact]
    public async Task EncodeSign1Async_WhenAProtectedChainIsAsked_WritesTheChainProtected()
    {
        await using var host = new CoseTestHost();

        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );

        var info = host.Serializer.Inspect(message, null);
        Assert.Equal(
            Certificates.ChainOf(Certificates.Leaf),
            Chain(info.ProtectedHeaders[CoseHeaderLabels.X509Chain])
        );
        Assert.False(info.ProtectedHeaders.ContainsKey(CoseHeaderLabels.X509Thumbprint));
    }

    [Fact]
    public async Task EncodeSign1Async_WhenAnUnprotectedChainIsAsked_ProtectsItWithItsThumbprint()
    {
        await using var host = new CoseTestHost();

        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.UnprotectedChain,
            CancellationToken.None
        );

        var info = host.Serializer.Inspect(message, null);
        var expected = CoseX509Headers.CreateThumbprintFromHash(
            SHA256.HashData(Certificates.Leaf.RawData)
        );
        Assert.Equal(
            Certificates.ChainOf(Certificates.Leaf),
            Chain(info.UnprotectedHeaders[CoseHeaderLabels.X509Chain])
        );
        Assert.False(info.ProtectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain));
        Assert.Equal(
            Encoded(expected),
            Encoded(info.ProtectedHeaders[CoseHeaderLabels.X509Thumbprint])
        );
    }

    [Fact]
    public async Task EncodeSign1Async_WhenAThumbprintIsAsked_WritesTheThumbprintAlone()
    {
        await using var host = new CoseTestHost();

        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.Thumbprint,
            CancellationToken.None
        );

        var info = host.Serializer.Inspect(message, null);
        Assert.True(info.ProtectedHeaders.ContainsKey(CoseHeaderLabels.X509Thumbprint));
        Assert.False(info.ProtectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain));
        Assert.False(info.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain));
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheKeyHasOneCertificate_WritesAByteString()
    {
        await using var host = new CoseTestHost();
        var key = host.KeyFactory.Create(new KeyMetadata(), Certificates.SelfIssuedLeaf);

        var message = await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(key, CoseAlgorithms.Es256),
            new CoseEncodingParameters
            {
                CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
            },
            CancellationToken.None
        );

        var info = host.Serializer.Inspect(message, null);
        var value = info.ProtectedHeaders[CoseHeaderLabels.X509Chain];
        Assert.True(value.TryGetByteString(out var certificate));
        Assert.Equal(Certificates.SelfIssuedLeaf.RawData, certificate.ToArray());
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheKeyCarriesNoCertificate_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Serializer.EncodeSign1Async(
                Content,
                new CoseCredentials(key, CoseAlgorithms.Es256),
                new CoseEncodingParameters
                {
                    CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
                },
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("a signing key that carries its certificate", exception.Message);
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheCallerSetsX5chain_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);
        var options = new CoseEncodingParameters
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
            ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.X509Chain] = CoseValue.FromByteString([0x01]),
            },
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Serializer.EncodeSign1Async(
                Content,
                new CoseCredentials(key, CoseAlgorithms.Es256),
                options,
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains(
            "The library writes the x5chain and x5t header parameters",
            exception.Message
        );
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheCertificateHeadersAreNotDefined_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);
        var options = new CoseEncodingParameters
        {
            CertificateHeaders = (CoseCertificateHeaders)99,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Serializer.EncodeSign1Async(
                Content,
                new CoseCredentials(key, CoseAlgorithms.Es256),
                options,
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("not a defined value", exception.Message);
    }

    #endregion

    #region EncodeSignAsync Tests

    [Fact]
    public async Task EncodeSignAsync_WhenASignerAsksForItsChain_WritesItInTheSignature()
    {
        await using var host = new CoseTestHost();
        var key = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);
        var signer = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256))
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
        };

        var message = await host.Serializer.EncodeSignAsync(
            Content,
            [signer],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var info = host.Serializer.Inspect(message, null);
        var signature = Assert.Single(info.Signatures);
        Assert.Equal(
            Certificates.ChainOf(Certificates.Leaf),
            Chain(signature.ProtectedHeaders[CoseHeaderLabels.X509Chain])
        );
        Assert.False(info.ProtectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain));
        Assert.False(info.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain));
    }

    [Fact]
    public async Task EncodeSignAsync_WhenTheBodyAsksForAChain_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);
        var signer = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Serializer.EncodeSignAsync(
                Content,
                [signer],
                new CoseEncodingParameters
                {
                    CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
                },
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("Only a COSE_Sign1 message or a COSE_Sign signer", exception.Message);
    }

    #endregion

    #region EncodeMac0 Tests

    [Fact]
    public async Task EncodeMac0_WhenCertificateHeadersAreAsked_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeMac0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.HmacSha256),
                ChainEncodingParameters
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("Only a COSE_Sign1 message or a COSE_Sign signer", exception.Message);
    }

    #endregion

    #region EncodeMac Tests

    [Fact]
    public async Task EncodeMac_WhenCertificateHeadersAreAsked_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeMac(
                Content,
                new CoseRecipients(
                    CoseAlgorithms.HmacSha256,
                    [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.Direct))]
                ),
                ChainEncodingParameters
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("Only a COSE_Sign1 message or a COSE_Sign signer", exception.Message);
    }

    #endregion

    #region EncodeEncrypt0 Tests

    [Fact]
    public async Task EncodeEncrypt0_WhenCertificateHeadersAreAsked_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                ChainEncodingParameters
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("Only a COSE_Sign1 message or a COSE_Sign signer", exception.Message);
    }

    #endregion

    #region EncodeEncrypt Tests

    [Fact]
    public async Task EncodeEncrypt_WhenCertificateHeadersAreAsked_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt(
                Content,
                new CoseRecipients(
                    CoseAlgorithms.A128Gcm,
                    [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.Direct))]
                ),
                ChainEncodingParameters
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("Only a COSE_Sign1 message or a COSE_Sign signer", exception.Message);
    }

    #endregion

    #region Verify Tests

    [Fact]
    public async Task Verify_WhenTheChainBuildsToTheRoot_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );

        var verified = host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy()));

        Assert.Equal(Content, verified.Content.ToArray());
        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(verified.Key);
        Assert.Equal(Certificates.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Verify_WhenAnUnprotectedChainIsProtectedByItsThumbprint_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.UnprotectedChain,
            CancellationToken.None
        );

        var verified = host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy()));

        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Fact]
    public async Task Verify_WhenTheRootIsNotTrusted_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );

        var code = FailureCode(() => host.Serializer.Verify(message, Trusting(OtherAnchor())));

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Fact]
    public async Task Verify_WhenTheLeafHasExpired_ThrowsInvalidCertificate()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.ExpiredLeaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );

        var code = FailureCode(() =>
            host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy()))
        );

        Assert.Equal(CoseFailureCodes.InvalidCertificate, code);
    }

    [Fact]
    public async Task Verify_WhenNoPolicyIsSet_TheChainSuppliesNoKey()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [],
        };

        var code = FailureCode(() => host.Serializer.Verify(message, parameters));

        Assert.Equal(CoseFailureCodes.KeyNotFound, code);
    }

    [Fact]
    public async Task Verify_WhenThePolicyTrustsTheSystemStore_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var policy = new X509ChainPolicy();
        policy.CustomTrustStore.Add(Certificates.Root);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.Verify(new byte[] { 0xA0 }, Trusting(policy))
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The certificate chain policy", exception.Message);
    }

    [Fact]
    public async Task Verify_WhenThePolicyNamesNoAnchor_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.Verify(new byte[] { 0xA0 }, Trusting(policy))
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The certificate chain policy", exception.Message);
    }

    [Theory]
    [InlineData(X509VerificationFlags.AllowUnknownCertificateAuthority)]
    [InlineData(X509VerificationFlags.IgnoreInvalidBasicConstraints)]
    [InlineData(X509VerificationFlags.IgnoreNotTimeValid)]
    [InlineData(X509VerificationFlags.IgnoreInvalidPolicy)]
    public async Task Verify_WhenThePolicyAllowsAFlagThatWeakensTrust_ThrowsArgumentException(
        X509VerificationFlags flag
    )
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );
        var policy = Certificates.CreatePolicy();
        policy.VerificationFlags |= flag;

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.Verify(message, Trusting(policy))
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task Verify_WhenThePolicyIgnoresRevocationUnknown_StillVerifies()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );
        var policy = Certificates.CreatePolicy();
        policy.VerificationFlags =
            X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown;

        var verified = host.Serializer.Verify(message, Trusting(policy));

        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Fact]
    public async Task Verify_WhenTheLayerCarriesNoChain_UsesTheCallersKeys()
    {
        await using var host = new CoseTestHost();
        var signingKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var publicKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y
        );
        var message = await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var verified = host.Serializer.Verify(
            message,
            Trusting(Certificates.CreatePolicy(), publicKey)
        );

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Same(publicKey, verified.Key);
    }

    [Fact]
    public async Task Verify_WhenASignatureCarriesItsChain_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var message = await SignWithSignerAsync(host, CancellationToken.None);

        var verified = host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy()));

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.NotNull(verified.Signature);
    }

    [Fact]
    public async Task Verify_WhenNoSignatureCertificateIsTrusted_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var message = await SignWithSignerAsync(host, CancellationToken.None);

        var code = FailureCode(() => host.Serializer.Verify(message, Trusting(OtherAnchor())));

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Fact]
    public async Task Verify_WhenTheChainIsUntrustedAndKeysHoldTheLeafKey_ThrowsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.ProtectedChain,
            CancellationToken.None
        );
        var leafKey = host.KeyFactory.Create(new KeyMetadata(), Certificates.Leaf);

        var code = FailureCode(() =>
            host.Serializer.Verify(message, Trusting(OtherAnchor(), leafKey))
        );

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, code);
    }

    [Fact]
    public async Task Verify_WhenOneSignatureCertificateIsUntrusted_VerifiesWithTheOtherSignature()
    {
        await using var host = new CoseTestHost();
        var untrustedKey = host.KeyFactory.Create(new KeyMetadata(), Certificates.SelfIssuedLeaf);
        var trustedKey = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);
        var untrustedSigner = new CoseSigner(
            new CoseCredentials(untrustedKey, CoseAlgorithms.Es256)
        )
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
        };
        var trustedSigner = new CoseSigner(new CoseCredentials(trustedKey, CoseAlgorithms.Es256))
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
        };
        var message = await host.Serializer.EncodeSignAsync(
            Content,
            [untrustedSigner, trustedSigner],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var verified = host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy()));

        Assert.Equal(Content, verified.Content.ToArray());
        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(verified.Key);
        Assert.Equal(Certificates.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task Verify_WhenAnotherSignatureHadAKeyToTry_ThrowsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var untrustedKey = host.KeyFactory.Create(new KeyMetadata(), Certificates.SelfIssuedLeaf);
        var plainKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var otherKey = host.KeyFactory.Create(new KeyMetadata(), Certificates.Leaf);
        var untrustedSigner = new CoseSigner(
            new CoseCredentials(untrustedKey, CoseAlgorithms.Es256)
        )
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
        };
        var plainSigner = new CoseSigner(new CoseCredentials(plainKey, CoseAlgorithms.Es256));
        var message = await host.Serializer.EncodeSignAsync(
            Content,
            [untrustedSigner, plainSigner],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var code = FailureCode(() =>
            host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy(), otherKey))
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, code);
    }

    [Fact]
    public async Task Verify_WhenAThumbprintAloneNamesACallersKey_VerifiesWithTheNamedKeyNotAnotherKeyOfTheSameSigner()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.Thumbprint,
            CancellationToken.None
        );
        // The same signing key under another certificate, which the x5t doesn't name, so it verifies the signature too.
        using var signingKey = Certificates.Leaf.GetECDsaPrivateKey()!;
        var sameKeyRequest = new CertificateRequest(
            "CN=Test Same Key",
            signingKey,
            HashAlgorithmName.SHA256
        );
        using var sameKeyCertificate = sameKeyRequest.CreateSelfSigned(
            Certificates.Leaf.NotBefore,
            Certificates.Leaf.NotAfter
        );
        var otherKey = host.KeyFactory.Create(new KeyMetadata(), sameKeyCertificate);
        var leafKey = Certificates.CreateSigningKey(host.KeyFactory, Certificates.Leaf);

        var verified = host.Serializer.Verify(
            message,
            Trusting(Certificates.CreatePolicy(), otherKey, leafKey)
        );

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Same(leafKey, verified.Key);
    }

    [Fact]
    public async Task Verify_WhenAThumbprintAloneNamesNoCallersKey_ThrowsCertificateThumbprintMismatch()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(
            host,
            Certificates.Leaf,
            CoseCertificateHeaders.Thumbprint,
            CancellationToken.None
        );
        var otherKey = host.KeyFactory.Create(new KeyMetadata(), Certificates.SelfIssuedLeaf);

        var code = FailureCode(() =>
            host.Serializer.Verify(message, Trusting(Certificates.CreatePolicy(), otherKey))
        );

        Assert.Equal(CoseFailureCodes.CertificateThumbprintMismatch, code);
    }

    #endregion
}
