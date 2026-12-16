// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public class CoseCountersignatureVerifyTests
{
    /// <summary>
    /// The key identifier of the P-521 key of the COSE working group examples.
    /// </summary>
    private const string Es512KeyId = "bilbo.baggins@hobbiton.example";

    /// <summary>
    /// Decodes hexadecimal text into bytes.
    /// </summary>
    private static byte[] Hex(string hex) => CoseTestKeys.Hex(hex);

    /// <summary>
    /// Creates verification parameters that permit one algorithm and trust the keys.
    /// </summary>
    private static CoseCountersignatureParameters Parameters(
        int algorithm,
        params SecretKey[] keys
    ) => new() { ValidAlgorithms = [algorithm], Keys = keys };

    /// <summary>
    /// Creates the public P-256 key of the test vectors with the key identifier <c>11</c>.
    /// </summary>
    private static SecretKey EcPublic(CoseTestHost host) =>
        CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            keyId: "11"
        );

    /// <summary>
    /// Creates the Ed25519 key of the COSE working group examples, whose key identifier is <c>11</c>.
    /// </summary>
    private static SecretKey Ed25519(CoseTestHost host) =>
        CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");

    /// <summary>
    /// Creates verification parameters that trust the Ed25519 key and name EdDSA for an abbreviated countersignature.
    /// </summary>
    private static CoseCountersignatureParameters AbbreviatedParameters(CoseTestHost host) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            AbbreviatedAlgorithm = CoseAlgorithmIdentifiers.EdDsa,
        };

    /// <summary>
    /// Runs an action that must throw a <see cref="CoseException"/> and returns its failure code.
    /// </summary>
    private static string FailureCode(Action action) =>
        Assert.Throws<CoseException>(action).FailureCode;

    /// <summary>
    /// Asserts that there is one result, which failed with the code on the message body.
    /// </summary>
    private static void AssertFailedOnTheBody(
        IReadOnlyList<CoseCountersignatureResult> results,
        string failureCode
    )
    {
        var result = Assert.Single(results);
        Assert.False(result.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Message, result.Target);
        Assert.Equal(failureCode, result.FailureCode);
        Assert.False(string.IsNullOrEmpty(result.FailureReason));
        Assert.Null(result.Key);
    }

    /// <summary>
    /// Asserts that there is one result, an abbreviated countersignature that verified with EdDSA.
    /// </summary>
    private static void AssertAbbreviatedVerified(IReadOnlyList<CoseCountersignatureResult> results)
    {
        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.True(result.IsAbbreviated);
        Assert.Null(result.Headers);
        Assert.Equal(0, result.Index);
        Assert.NotNull(result.Algorithm);
        Assert.Equal(CoseAlgorithmIdentifiers.EdDsa, result.Algorithm.Identifier);
    }

    /// <summary>
    /// Asserts that there is one result, which verified with the algorithm on the message body.
    /// </summary>
    private static void AssertVerifiedOnTheBody(
        IReadOnlyList<CoseCountersignatureResult> results,
        int algorithm
    )
    {
        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Message, result.Target);
        Assert.Equal(0, result.Index);
        Assert.NotNull(result.Algorithm);
        Assert.Equal(algorithm, result.Algorithm.Identifier);
    }

    /// <summary>
    /// Countersigns <see cref="CoseVectors.V7Mac0"/> with ES256 and the chain of the test leaf's certificate in the
    /// countersignature's protected header bucket.
    /// </summary>
    private static async ValueTask<byte[]> CountersignWithChainAsync(
        CoseTestHost host,
        CoseTestCertificates certificates,
        CancellationToken cancellationToken
    )
    {
        var key = certificates.CreateSigningKey(host.KeyFactory, certificates.Leaf);
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256))
        {
            CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
        };

        return await host.Serializer.CountersignAsync(
            Hex(CoseVectors.V7Mac0),
            countersigner,
            new CoseCountersigningParameters(),
            cancellationToken
        );
    }

    #region VerifyCountersignatures Tests

    [Fact]
    public async Task VerifyCountersignatures_RfcSign_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es256, EcPublic(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedSign),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.Es256);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcSign1_VerifiesTheEs512Countersignature()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP521Public(host.KeyFactory, Es512KeyId);
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es512, key);

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedSign1),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.Es512);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcEncrypt_RefusesItsProtectedRecipient()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP521Public(host.KeyFactory, Es512KeyId);
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es512, key);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.VerifyCountersignatures(
                Hex(CoseVectors.CountersignedEncrypt),
                parameters
            )
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal("The protected header bucket of a recipient is not empty.", exception.Message);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcEncryptWithADirectRecipient_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP521Public(host.KeyFactory, Es512KeyId);
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es512, key);

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedEncryptDirectRecipient),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.Es512);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcEncrypt0_VerifiesWithoutTheContentKey()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedEncrypt0),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcMac_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcMac0_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_SignatureCountersignature_TargetsTheSignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedSignature),
            parameters
        );

        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Signature(0), result.Target);
        Assert.Equal(0, result.Index);
        Assert.NotNull(result.Algorithm);
        Assert.Equal(CoseAlgorithmIdentifiers.EdDsa, result.Algorithm.Identifier);
    }

    [Fact]
    public async Task VerifyCountersignatures_NoCountersignature_ReturnsNoResult()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(Hex(CoseVectors.V7Mac0), parameters);

        Assert.Empty(results);
    }

    [Fact]
    public async Task VerifyCountersignatures_ChangedPayload_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));
        var changed = CoseVectors.CountersignedEncrypt0[..^2] + "0B";

        var results = host.Serializer.VerifyCountersignatures(Hex(changed), parameters);

        AssertFailedOnTheBody(results, CoseFailureCodes.InvalidSignature);
    }

    [Fact]
    public async Task VerifyCountersignatures_ChangedSignature_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP521Public(host.KeyFactory, Es512KeyId);
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es512, key);
        var changed = CoseVectors.CountersignedSign1[..^2] + "53";

        var results = host.Serializer.VerifyCountersignatures(Hex(changed), parameters);

        AssertFailedOnTheBody(results, CoseFailureCodes.InvalidSignature);
    }

    [Fact]
    public async Task VerifyCountersignatures_ChangedProtectedHeader_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));
        var changed = "D18443A10106" + CoseVectors.CountersignedMac0[12..];

        var results = host.Serializer.VerifyCountersignatures(Hex(changed), parameters);

        AssertFailedOnTheBody(results, CoseFailureCodes.InvalidSignature);
    }

    [Fact]
    public async Task VerifyCountersignatures_MovedToAnotherMessage_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignatureFromAnotherMessage),
            parameters
        );

        AssertFailedOnTheBody(results, CoseFailureCodes.InvalidSignature);
    }

    [Fact]
    public async Task VerifyCountersignatures_MovedToAnotherLayer_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.SignatureCountersignatureOnBody),
            parameters
        );

        AssertFailedOnTheBody(results, CoseFailureCodes.InvalidSignature);
    }

    [Fact]
    public async Task VerifyCountersignatures_OneOfTwoFails_ReportsEach()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0Twice),
            parameters
        );

        Assert.Equal(2, results.Count);
        Assert.Equal(0, results[0].Index);
        Assert.True(results[0].IsVerified);
        Assert.Equal(1, results[1].Index);
        Assert.Equal(CoseFailureCodes.InvalidSignature, results[1].FailureCode);
    }

    [Fact]
    public async Task VerifyCountersignatures_AlgorithmNotPermitted_ReportsIt()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es256, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0),
            parameters
        );

        AssertFailedOnTheBody(results, CoseFailureCodes.AlgorithmNotPermitted);
    }

    [Fact]
    public async Task VerifyCountersignatures_NoKeyOfTheCountersigner_ReportsKeyNotFound()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, EcPublic(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0),
            parameters
        );

        AssertFailedOnTheBody(results, CoseFailureCodes.KeyNotFound);
    }

    [Fact]
    public async Task VerifyCountersignatures_AbbreviatedWithoutItsAlgorithm_ReportsAlgorithmNotPermitted()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.AbbreviatedEncrypt0),
            parameters
        );

        var result = Assert.Single(results);
        Assert.True(result.IsAbbreviated);
        Assert.Equal(CoseFailureCodes.AlgorithmNotPermitted, result.FailureCode);
        Assert.Equal(
            "The algorithm of the abbreviated countersignature is not permitted.",
            result.FailureReason
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_AbbreviatedEncrypt0_VerifiesWithTheNamedAlgorithm()
    {
        await using var host = new CoseTestHost();
        var parameters = AbbreviatedParameters(host);

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.AbbreviatedEncrypt0),
            parameters
        );

        AssertAbbreviatedVerified(results);
    }

    [Fact]
    public async Task VerifyCountersignatures_AbbreviatedMac0_VerifiesWithTheNamedAlgorithm()
    {
        await using var host = new CoseTestHost();
        var parameters = AbbreviatedParameters(host);

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.AbbreviatedMac0),
            parameters
        );

        AssertAbbreviatedVerified(results);
    }

    [Fact]
    public async Task VerifyCountersignatures_DetachedContentMissing_ThrowsDetachedContent()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));
        var detached = CoseVectors.CountersignedMac0.Replace("54" + CoseTestKeys.Content, "F6");

        Assert.Equal(
            CoseFailureCodes.DetachedContent,
            FailureCode(() => host.Serializer.VerifyCountersignatures(Hex(detached), parameters))
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_DetachedContentSupplied_Verifies()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            DetachedContent = Hex(CoseTestKeys.Content),
        };
        var detached = CoseVectors.CountersignedMac0.Replace("54" + CoseTestKeys.Content, "F6");

        var results = host.Serializer.VerifyCountersignatures(Hex(detached), parameters);

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_MoreThanTheMaximum_ThrowsLimitExceeded()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 1);
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        Assert.Equal(
            CoseFailureCodes.LimitExceeded,
            FailureCode(() =>
                host.Serializer.VerifyCountersignatures(
                    Hex(CoseVectors.CountersignedMac0Twice),
                    parameters
                )
            )
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_AtTheMaximum_VerifiesEach()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 2);
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0Twice),
            parameters
        );

        Assert.Equal(2, results.Count);
    }

    [Fact]
    public async Task VerifyCountersignatures_NoValidAlgorithm_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [],
            Keys = [Ed25519(host)],
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.VerifyCountersignatures(Hex(CoseVectors.CountersignedMac0), parameters)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "At least one valid algorithm must be named.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_AbbreviatedAlgorithmNotASignature_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            AbbreviatedAlgorithm = CoseAlgorithmIdentifiers.HmacSha256,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.VerifyCountersignatures(Hex(CoseVectors.AbbreviatedMac0), parameters)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "The abbreviated algorithm is not a registered COSE signature algorithm.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_NegativeClockSkew_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            ClockSkew = TimeSpan.FromSeconds(-1),
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.VerifyCountersignatures(Hex(CoseVectors.CountersignedMac0), parameters)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "The clock skew must not be negative.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_ExternalAadOfTheCountersigning_Verifies()
    {
        await using var host = new CoseTestHost();
        var aad = new byte[] { 1, 2 };
        var signer = new CoseSigner(new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa));
        var countersigned = await host.Serializer.CountersignAsync(
            Hex(CoseVectors.V7Mac0),
            signer,
            new CoseCountersigningParameters { ExternalAad = aad },
            CancellationToken.None
        );
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            ExternalAad = aad,
        };

        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_ExternalAadMissing_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var signer = new CoseSigner(new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa));
        var countersigned = await host.Serializer.CountersignAsync(
            Hex(CoseVectors.V7Mac0),
            signer,
            new CoseCountersigningParameters { ExternalAad = new byte[] { 1, 2 } },
            CancellationToken.None
        );
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);

        AssertFailedOnTheBody(results, CoseFailureCodes.InvalidSignature);
    }

    [Fact]
    public async Task VerifyCountersignatures_UntaggedMessageOfItsType_Verifies()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            UntaggedMessageType = CoseMessageType.Mac0,
        };

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0[2..]),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_ChainOfTheCountersignerBuildsToTheAnchor_Verifies()
    {
        await using var host = new CoseTestHost();
        using var certificates = new CoseTestCertificates();
        var countersigned = await CountersignWithChainAsync(
            host,
            certificates,
            CancellationToken.None
        );
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [],
            CertificateChainPolicy = certificates.CreatePolicy(),
        };

        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.Es256);
        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(results[0].Key);
        Assert.Equal(certificates.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task VerifyCountersignatures_ChainOfTheCountersignerIsUntrusted_ReportsUntrustedCertificate()
    {
        await using var host = new CoseTestHost();
        using var certificates = new CoseTestCertificates();
        var countersigned = await CountersignWithChainAsync(
            host,
            certificates,
            CancellationToken.None
        );
        var policy = certificates.CreatePolicy();
        policy.CustomTrustStore.Clear();
        policy.CustomTrustStore.Add(certificates.SelfIssuedLeaf);
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [],
            CertificateChainPolicy = policy,
        };

        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);

        AssertFailedOnTheBody(results, CoseFailureCodes.UntrustedCertificate);
    }

    [Fact]
    public async Task VerifyCountersignatures_PolicyThatTrustsTheSystemStore_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        using var certificates = new CoseTestCertificates();
        var policy = certificates.CreatePolicy();
        policy.TrustMode = X509ChainTrustMode.System;
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            CertificateChainPolicy = policy,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.VerifyCountersignatures(Hex(CoseVectors.CountersignedMac0), parameters)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion
}
