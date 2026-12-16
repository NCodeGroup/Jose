// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

// See ADR-1670.
public class CoseStandaloneCountersignatureTests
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
    /// Creates a countersigner that signs with the Ed25519 key and EdDSA.
    /// </summary>
    private static CoseSigner Ed25519Signer(CoseTestHost host) =>
        new(new CoseCredentials(Ed25519(host), CoseAlgorithms.EdDsa));

    /// <summary>
    /// Creates a standalone countersignature of an encoded message, given as hexadecimal text, with the Ed25519 key and
    /// EdDSA.
    /// </summary>
    private static ValueTask<byte[]> CountersignStandaloneEd25519Async(
        CoseTestHost host,
        string hex,
        CoseCountersigningParameters options,
        CancellationToken cancellationToken
    ) =>
        host.Serializer.CountersignStandaloneAsync(
            Hex(hex),
            Ed25519Signer(host),
            options,
            cancellationToken
        );

    #region CountersignStandaloneAsync Tests

    [Fact]
    public async Task CountersignStandaloneAsync_Encrypt0Body_WritesTheRfcCountersignatureAlone()
    {
        await using var host = new CoseTestHost();

        var countersignature = await CountersignStandaloneEd25519Async(
            host,
            CoseVectors.V11Encrypt0,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.StandaloneEncrypt0Countersignature, ToHex(countersignature));
    }

    [Fact]
    public async Task CountersignStandaloneAsync_Signature_WritesTheWorkingGroupCountersignatureAlone()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningParameters
        {
            Target = CoseCountersignatureTarget.Signature(0),
        };

        var countersignature = await CountersignStandaloneEd25519Async(
            host,
            CoseVectors.SignForCountersignature,
            options,
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.StandaloneSignatureCountersignature, ToHex(countersignature));
    }

    [Fact]
    public async Task CountersignStandaloneAsync_TargetNotInTheMessage_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningParameters
        {
            Target = CoseCountersignatureTarget.Signature(0),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            CountersignStandaloneEd25519Async(
                    host,
                    CoseVectors.V7Mac0,
                    options,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task CountersignStandaloneAsync_MacCredentials_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.HmacSha256));

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            host
                .Serializer.CountersignStandaloneAsync(
                    Hex(CoseVectors.V7Mac0),
                    countersigner,
                    new CoseCountersigningParameters(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("countersigner", exception.ParamName);
    }

    [Fact]
    public async Task CountersignStandaloneAsync_AtTheMaximum_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 1);

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            CountersignStandaloneEd25519Async(
                    host,
                    CoseVectors.CountersignedMac0,
                    new CoseCountersigningParameters(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("message", exception.ParamName);
    }

    #endregion

    #region VerifyStandaloneCountersignature Tests

    /// <summary>
    /// Creates verification parameters that permit the algorithms and trust the keys.
    /// </summary>
    private static CoseCountersignatureParameters Parameters(
        int[] algorithms,
        params SecretKey[] keys
    ) => new() { ValidAlgorithms = algorithms, Keys = keys };

    /// <summary>
    /// Verifies a standalone countersignature with the Ed25519 key and EdDSA.
    /// </summary>
    private static CoseCountersignatureResult VerifyEd25519(
        CoseTestHost host,
        string message,
        string countersignature,
        CoseCountersignatureTarget target
    ) =>
        host.Serializer.VerifyStandaloneCountersignature(
            Hex(message),
            Hex(countersignature),
            target,
            Parameters([CoseAlgorithmIdentifiers.EdDsa], Ed25519(host))
        );

    [Fact]
    public async Task VerifyStandaloneCountersignature_RfcEncrypt0Countersignature_Verifies()
    {
        await using var host = new CoseTestHost();

        var result = VerifyEd25519(
            host,
            CoseVectors.V11Encrypt0,
            CoseVectors.StandaloneEncrypt0Countersignature,
            CoseCountersignatureTarget.Message
        );

        Assert.True(result.IsVerified, result.FailureCode);
        Assert.Equal(CoseCountersignatureTarget.Message, result.Target);
        Assert.Equal(0, result.Index);
        Assert.False(result.IsAbbreviated);
        Assert.Equal(CoseAlgorithmIdentifiers.EdDsa, result.Algorithm?.Identifier);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_SignatureCountersignature_VerifiesAgainstTheSignature()
    {
        await using var host = new CoseTestHost();

        var result = VerifyEd25519(
            host,
            CoseVectors.SignForCountersignature,
            CoseVectors.StandaloneSignatureCountersignature,
            CoseCountersignatureTarget.Signature(0)
        );

        Assert.True(result.IsVerified, result.FailureCode);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_OtherMessage_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();

        var result = VerifyEd25519(
            host,
            CoseVectors.V7Mac0,
            CoseVectors.StandaloneEncrypt0Countersignature,
            CoseCountersignatureTarget.Message
        );

        Assert.False(result.IsVerified);
        Assert.Equal(CoseFailureCodes.InvalidSignature, result.FailureCode);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_OtherLayer_ReportsInvalidSignature()
    {
        await using var host = new CoseTestHost();

        var result = VerifyEd25519(
            host,
            CoseVectors.SignForCountersignature,
            CoseVectors.StandaloneSignatureCountersignature,
            CoseCountersignatureTarget.Message
        );

        Assert.False(result.IsVerified);
        Assert.Equal(CoseFailureCodes.InvalidSignature, result.FailureCode);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_KeyNotTrusted_ReportsKeyNotFound()
    {
        await using var host = new CoseTestHost();
        var other = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y
        );

        var result = host.Serializer.VerifyStandaloneCountersignature(
            Hex(CoseVectors.V11Encrypt0),
            Hex(CoseVectors.StandaloneEncrypt0Countersignature),
            CoseCountersignatureTarget.Message,
            Parameters([CoseAlgorithmIdentifiers.EdDsa], other)
        );

        Assert.False(result.IsVerified);
        Assert.Equal(CoseFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_TargetNotInTheMessage_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<ArgumentException>(() =>
            VerifyEd25519(
                host,
                CoseVectors.V11Encrypt0,
                CoseVectors.StandaloneEncrypt0Countersignature,
                CoseCountersignatureTarget.Signature(0)
            )
        );

        Assert.Equal("target", exception.ParamName);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_Untagged_ThrowsUntaggedMessage()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            VerifyEd25519(
                host,
                CoseVectors.V11Encrypt0,
                CoseVectors.StandaloneEncrypt0Countersignature[2..],
                CoseCountersignatureTarget.Message
            )
        );

        Assert.Equal(CoseFailureCodes.UntaggedMessage, exception.FailureCode);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_Es256Countersignature_Verifies()
    {
        await using var host = new CoseTestHost();
        var privateKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D,
            "notary"
        );
        var publicKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            keyId: "notary"
        );
        var countersigner = new CoseSigner(new CoseCredentials(privateKey, CoseAlgorithms.Es256));
        var countersignature = await host.Serializer.CountersignStandaloneAsync(
            Hex(CoseVectors.V7Mac0),
            countersigner,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var result = host.Serializer.VerifyStandaloneCountersignature(
            Hex(CoseVectors.V7Mac0),
            countersignature,
            CoseCountersignatureTarget.Message,
            Parameters([CoseAlgorithmIdentifiers.Es256], publicKey)
        );

        Assert.True(result.IsVerified, result.FailureCode);
    }

    #endregion

    #region AttachCountersignature Tests

    /// <summary>
    /// Attaches a standalone countersignature, given as hexadecimal text, to a message, given as hexadecimal text.
    /// </summary>
    private static byte[] Attach(
        CoseTestHost host,
        string message,
        string countersignature,
        CoseCountersignatureTarget target
    ) => host.Serializer.AttachCountersignature(Hex(message), Hex(countersignature), target, null);

    [Fact]
    public async Task AttachCountersignature_RfcEncrypt0Countersignature_WritesTheRfcExample()
    {
        await using var host = new CoseTestHost();

        var attached = Attach(
            host,
            CoseVectors.V11Encrypt0,
            CoseVectors.StandaloneEncrypt0Countersignature,
            CoseCountersignatureTarget.Message
        );

        Assert.Equal(CoseVectors.CountersignedEncrypt0, ToHex(attached));
    }

    [Fact]
    public async Task AttachCountersignature_SecondCountersignature_WritesAnArray()
    {
        await using var host = new CoseTestHost();

        var attached = Attach(
            host,
            CoseVectors.CountersignedMac0,
            CoseVectors.StandaloneMacCountersignature,
            CoseCountersignatureTarget.Message
        );

        Assert.Equal(CoseVectors.CountersignedMac0Twice, ToHex(attached));
    }

    [Fact]
    public async Task AttachCountersignature_Signature_WritesTheWorkingGroupExample()
    {
        await using var host = new CoseTestHost();

        var attached = Attach(
            host,
            CoseVectors.SignForCountersignature,
            CoseVectors.StandaloneSignatureCountersignature,
            CoseCountersignatureTarget.Signature(0)
        );

        Assert.Equal(CoseVectors.CountersignedSignature, ToHex(attached));
    }

    [Fact]
    public async Task AttachCountersignature_AtTheMaximum_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 1);

        var exception = Assert.Throws<ArgumentException>(() =>
            Attach(
                host,
                CoseVectors.CountersignedMac0,
                CoseVectors.StandaloneMacCountersignature,
                CoseCountersignatureTarget.Message
            )
        );

        Assert.Equal("message", exception.ParamName);
    }

    [Fact]
    public async Task AttachCountersignature_TargetNotInTheMessage_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<ArgumentException>(() =>
            Attach(
                host,
                CoseVectors.V11Encrypt0,
                CoseVectors.StandaloneEncrypt0Countersignature,
                CoseCountersignatureTarget.Signature(0)
            )
        );

        Assert.Equal("target", exception.ParamName);
    }

    [Fact]
    public async Task AttachCountersignature_MalformedCountersignature_ThrowsInvalidMessage()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            Attach(host, CoseVectors.V11Encrypt0, "D383404040", CoseCountersignatureTarget.Message)
        );

        Assert.Equal(CoseFailureCodes.InvalidMessage, exception.FailureCode);
    }

    #endregion
}
