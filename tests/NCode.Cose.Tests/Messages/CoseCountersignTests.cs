// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public class CoseCountersignTests
{
    /// <summary>
    /// Decodes hexadecimal text into bytes.
    /// </summary>
    private static byte[] Hex(string hex) => CoseTestKeys.Hex(hex);

    /// <summary>
    /// Encodes bytes as upper-case hexadecimal text.
    /// </summary>
    private static string ToHex(byte[] bytes) =>
        BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.HexUpper);

    /// <summary>
    /// Creates the Ed25519 key of the COSE working group examples, whose key identifier is <c>11</c>.
    /// </summary>
    private static SecretKey Ed25519(CoseTestHost host) =>
        CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");

    /// <summary>
    /// Creates the private P-256 key of the test vectors with a key identifier.
    /// </summary>
    private static SecretKey EcPrivate(CoseTestHost host, string keyId) =>
        CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D,
            keyId
        );

    /// <summary>
    /// Creates a countersigner that signs with the Ed25519 key and EdDSA.
    /// </summary>
    private static CoseSigner Ed25519Signer(CoseTestHost host) =>
        new(new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa));

    /// <summary>
    /// Countersigns an encoded message, given as hexadecimal text, with the Ed25519 key and EdDSA.
    /// </summary>
    private static ValueTask<byte[]> CountersignEd25519Async(
        CoseTestHost host,
        string hex,
        CoseCountersigningParameters options,
        CancellationToken cancellationToken
    ) =>
        host.Serializer.CountersignAsync(Hex(hex), Ed25519Signer(host), options, cancellationToken);

    /// <summary>
    /// Creates verification parameters that permit the algorithms and trust the keys.
    /// </summary>
    private static CoseCountersignatureParameters Parameters(
        int[] algorithms,
        params SecretKey[] keys
    ) => new() { ValidAlgorithms = algorithms, Keys = keys };

    /// <summary>
    /// Signs the content as an ES256 <c>COSE_Sign1</c> message with the key and countersigns it with the Ed25519 key.
    /// </summary>
    private static async ValueTask<byte[]> CountersignSign1Async(
        CoseTestHost host,
        SecretKey signingKey,
        CancellationToken cancellationToken
    )
    {
        var message = await host.Serializer.EncodeSign1Async(
            Hex(CoseTestKeys.Content),
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            cancellationToken
        );

        return await CountersignEd25519Async(
            host,
            ToHex(message),
            new CoseCountersigningParameters(),
            cancellationToken
        );
    }

    /// <summary>
    /// Countersigns <see cref="CoseVectors.V7Mac0"/> with the Ed25519 key, EdDSA and the critical header parameter
    /// <c>x</c> in the countersignature's protected bucket.
    /// </summary>
    private static ValueTask<byte[]> CountersignWithCriticalHeaderAsync(
        CoseTestHost host,
        CancellationToken cancellationToken
    )
    {
        var signer = new CoseSigner(new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa))
        {
            ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.Critical] = CoseValue.FromLabels(["x"]),
                ["x"] = CoseValue.FromInt64(1),
            },
        };

        return host.Serializer.CountersignAsync(
            Hex(CoseVectors.V7Mac0),
            signer,
            new CoseCountersigningParameters(),
            cancellationToken
        );
    }

    #region CountersignAsync Tests

    [Fact]
    public async Task CountersignAsync_Encrypt0Body_WritesTheRfcExample()
    {
        await using var host = new CoseTestHost();

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.V11Encrypt0,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.CountersignedEncrypt0, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_Mac0Body_WritesTheRfcExample()
    {
        await using var host = new CoseTestHost();

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.V7Mac0,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.CountersignedMac0, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_MacBody_WritesTheRfcExample()
    {
        await using var host = new CoseTestHost();

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.V8Mac,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.CountersignedMac, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_Signature_WritesTheWorkingGroupExample()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningParameters
        {
            Target = CoseCountersignatureTarget.Signature(0),
        };

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.SignForCountersignature,
            options,
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.CountersignedSignature, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_SecondCountersignature_BothVerify()
    {
        await using var host = new CoseTestHost();
        var p256 = EcPrivate(host, "p256");
        var signer = new CoseSigner(new CoseCredentials(p256, CoseAlgorithms.Es256));

        var countersigned = await host.Serializer.CountersignAsync(
            Hex(CoseVectors.CountersignedMac0),
            signer,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var parameters = Parameters(
            [CoseAlgorithmIdentifiers.EdDsa, CoseAlgorithmIdentifiers.Es256],
            Ed25519(host),
            p256
        );
        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);
        Assert.Equal(2, results.Count);
        Assert.All(results, result => Assert.True(result.IsVerified));
        Assert.Equal([0, 1], results.Select(result => result.Index));
    }

    [Fact]
    public async Task CountersignAsync_NestedTarget_CountersignsTheCountersignature()
    {
        await using var host = new CoseTestHost();
        var target = CoseCountersignatureTarget.Message.Countersignature(0);

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.CountersignedMac0,
            new CoseCountersigningParameters { Target = target },
            CancellationToken.None
        );

        var parameters = Parameters([CoseAlgorithmIdentifiers.EdDsa], Ed25519(host));
        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);
        Assert.Equal(2, results.Count);
        Assert.All(results, result => Assert.True(result.IsVerified));
        Assert.Equal(target, results[1].Target);
    }

    [Fact]
    public async Task CountersignAsync_Sign1_LeavesTheMessageVerifiable()
    {
        await using var host = new CoseTestHost();
        var signingKey = EcPrivate(host, "es");

        var countersigned = await CountersignSign1Async(host, signingKey, CancellationToken.None);

        var verified = host.Serializer.Verify(
            countersigned,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [signingKey],
            }
        );
        Assert.Equal(Hex(CoseTestKeys.Content), verified.Content.ToArray());
    }

    [Fact]
    public async Task CountersignAsync_Sign1_WritesAVerifiableCountersignature()
    {
        await using var host = new CoseTestHost();
        var signingKey = EcPrivate(host, "es");

        var countersigned = await CountersignSign1Async(host, signingKey, CancellationToken.None);

        var parameters = Parameters([CoseAlgorithmIdentifiers.EdDsa], Ed25519(host));
        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task CountersignAsync_DetachedContent_CoversTheSuppliedContent()
    {
        await using var host = new CoseTestHost();
        var detached = CoseVectors.V7Mac0.Replace("54" + CoseTestKeys.Content, "F6");
        var options = new CoseCountersigningParameters
        {
            DetachedContent = Hex(CoseTestKeys.Content),
        };

        var countersigned = await CountersignEd25519Async(
            host,
            detached,
            options,
            CancellationToken.None
        );

        var expected = CoseVectors.CountersignedMac0.Replace("54" + CoseTestKeys.Content, "F6");
        Assert.Equal(expected, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_CriticalHeader_IsReportedAsNotUnderstood()
    {
        await using var host = new CoseTestHost();

        var countersigned = await CountersignWithCriticalHeaderAsync(host, CancellationToken.None);

        var parameters = Parameters([CoseAlgorithmIdentifiers.EdDsa], Ed25519(host));
        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);
        Assert.Equal(
            CoseFailureCodes.CriticalHeaderNotUnderstood,
            Assert.Single(results).FailureCode
        );
    }

    [Fact]
    public async Task CountersignAsync_CriticalHeaderTheVerifierUnderstands_Verifies()
    {
        await using var host = new CoseTestHost();

        var countersigned = await CountersignWithCriticalHeaderAsync(host, CancellationToken.None);

        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [Ed25519(host)],
            UnderstoodCriticalHeaders = ["x"],
        };
        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task CountersignAsync_TargetNotInTheMessage_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningParameters
        {
            Target = CoseCountersignatureTarget.Signature(0),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            CountersignEd25519Async(host, CoseVectors.V7Mac0, options, CancellationToken.None)
                .AsTask()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task CountersignAsync_AtTheMaximum_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 1);

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            CountersignEd25519Async(
                    host,
                    CoseVectors.CountersignedMac0,
                    new CoseCountersigningParameters(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("message", exception.ParamName);
    }

    [Fact]
    public async Task CountersignAsync_BelowTheMaximum_WritesTheCountersignature()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 1);

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.V7Mac0,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.CountersignedMac0, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_MacCredentials_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);
        var signer = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.HmacSha256));

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            host
                .Serializer.CountersignAsync(
                    Hex(CoseVectors.V7Mac0),
                    signer,
                    new CoseCountersigningParameters(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.StartsWith(
            "The algorithm is not a registered COSE signature algorithm.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.Equal("countersigner", exception.ParamName);
    }

    [Fact]
    public async Task CountersignAsync_CallerSetsTheCountersignatureHeader_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var signer = new CoseSigner(new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa))
        {
            UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.Countersignature0] = CoseValue.FromByteString([1]),
            },
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            host
                .Serializer.CountersignAsync(
                    Hex(CoseVectors.V7Mac0),
                    signer,
                    new CoseCountersigningParameters(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.StartsWith(
            "The alg, IV, Partial IV and countersignature header parameters are set by the library.",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.Equal("countersigner", exception.ParamName);
    }

    [Fact]
    public async Task CountersignAsync_UntaggedMessage_WritesTheMessageUntagged()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningParameters
        {
            UntaggedMessageType = CoseMessageType.Mac0,
        };

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.V7Mac0[2..],
            options,
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.CountersignedMac0[2..], ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAsync_ExternalAad_ChangesTheCountersignature()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningParameters { ExternalAad = new byte[] { 1, 2 } };

        var countersigned = await CountersignEd25519Async(
            host,
            CoseVectors.V7Mac0,
            options,
            CancellationToken.None
        );

        Assert.NotEqual(CoseVectors.CountersignedMac0, ToHex(countersigned));
    }

    #endregion

    #region CountersignAbbreviatedAsync Tests

    [Fact]
    public async Task CountersignAbbreviatedAsync_Encrypt0Body_WritesTheExpectedMessage()
    {
        await using var host = new CoseTestHost();
        var credentials = new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa);

        var countersigned = await host.Serializer.CountersignAbbreviatedAsync(
            Hex(CoseVectors.V11Encrypt0),
            credentials,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.AbbreviatedEncrypt0, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAbbreviatedAsync_Mac0Body_WritesTheExpectedMessage()
    {
        await using var host = new CoseTestHost();
        var credentials = new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa);

        var countersigned = await host.Serializer.CountersignAbbreviatedAsync(
            Hex(CoseVectors.V7Mac0),
            credentials,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.AbbreviatedMac0, ToHex(countersigned));
    }

    [Fact]
    public async Task CountersignAbbreviatedAsync_LayerWithOne_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var credentials = new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa);

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            host
                .Serializer.CountersignAbbreviatedAsync(
                    Hex(CoseVectors.AbbreviatedMac0),
                    credentials,
                    new CoseCountersigningParameters(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task CountersignAbbreviatedAsync_Sign1_VerifiesWithTheNamedAlgorithm()
    {
        await using var host = new CoseTestHost();
        var key = EcPrivate(host, "es");
        var credentials = new CoseCredentials(key, CoseAlgorithms.Es256);
        var message = await host.Serializer.EncodeSign1Async(
            Hex(CoseTestKeys.Content),
            credentials,
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var countersigned = await host.Serializer.CountersignAbbreviatedAsync(
            message,
            credentials,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [key],
            AbbreviatedAlgorithm = CoseAlgorithmIdentifiers.Es256,
        };
        var results = host.Serializer.VerifyCountersignatures(countersigned, parameters);
        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.True(result.IsAbbreviated);
    }

    #endregion
}
