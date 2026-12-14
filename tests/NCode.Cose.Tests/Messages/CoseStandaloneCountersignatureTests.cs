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
        CoseCountersigningOptions options,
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
            new CoseCountersigningOptions(),
            CancellationToken.None
        );

        Assert.Equal(CoseVectors.StandaloneEncrypt0Countersignature, ToHex(countersignature));
    }

    [Fact]
    public async Task CountersignStandaloneAsync_Signature_WritesTheWorkingGroupCountersignatureAlone()
    {
        await using var host = new CoseTestHost();
        var options = new CoseCountersigningOptions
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
        var options = new CoseCountersigningOptions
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

        Assert.Equal("options", exception.ParamName);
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
                    new CoseCountersigningOptions(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("countersigner", exception.ParamName);
    }

    #endregion
}
