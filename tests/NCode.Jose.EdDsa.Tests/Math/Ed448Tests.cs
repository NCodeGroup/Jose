// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Jose.EdDsa.Math;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.Math;

// Validates the clean-room Ed448 implementation byte-for-byte against the independent oracle (public keys and the
// deterministic signatures must match exactly), plus cross-verification and tamper rejection.
public class Ed448Tests
{
    private static byte[] EmptyContext => [];

    /// <summary>
    /// Decodes a test vector's lowercase hexadecimal text.
    /// </summary>
    /// <param name="value">The hexadecimal text.</param>
    /// <returns>The bytes the text encodes.</returns>
    private static byte[] Hex(string value) =>
        BinaryTextEncoding.DecodeToArray(value, BinaryTextFormat.HexLower);

    /// <summary>
    /// Gets the Ed448 test vectors of RFC 8032 §7.4 that have no context, "Blank" and "1 octet": each case's secret
    /// key, public key, message and signature, in hexadecimal.
    /// </summary>
    public static TheoryData<string, string, string, string> Rfc8032Vectors { get; } =
        new()
        {
            {
                "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
                "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
                "",
                "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600"
            },
            {
                "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
                "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
                "03",
                "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00"
            },
        };

    [Fact]
    public void PublicKey_And_Signature_MatchOracle_ByteExact()
    {
        var random = new Random(448909);
        var seed = new byte[57];
        for (var i = 0; i < 50; i++)
        {
            random.NextBytes(seed);
            var message = new byte[random.Next(0, 300)];
            random.NextBytes(message);

            var myPublicKey = new byte[57];
            Ed448.GeneratePublicKey(seed, myPublicKey);
            var mySignature = new byte[114];
            Ed448.Sign(seed, message, mySignature);

            var oraclePrivate = new Ed448PrivateKeyParameters(seed, 0);
            var oraclePublic = oraclePrivate.GeneratePublicKey().GetEncoded();
            var signer = new Ed448Signer(EmptyContext);
            signer.Init(forSigning: true, oraclePrivate);
            signer.BlockUpdate(message, 0, message.Length);
            var oracleSignature = signer.GenerateSignature();

            Assert.Equal(oraclePublic, myPublicKey);
            Assert.Equal(oracleSignature, mySignature);

            Assert.True(Ed448.Verify(myPublicKey, message, oracleSignature));

            var verifier = new Ed448Signer(EmptyContext);
            verifier.Init(forSigning: false, new Ed448PublicKeyParameters(myPublicKey, 0));
            verifier.BlockUpdate(message, 0, message.Length);
            Assert.True(verifier.VerifySignature(mySignature));
        }
    }

    [Fact]
    public void Verify_RejectsTampering()
    {
        var seed = new byte[57];
        new Random(13).NextBytes(seed);
        var message = "ed448 round trip"u8.ToArray();

        var publicKey = new byte[57];
        Ed448.GeneratePublicKey(seed, publicKey);
        var signature = new byte[114];
        Ed448.Sign(seed, message, signature);

        Assert.True(Ed448.Verify(publicKey, message, signature));

        var tampered = (byte[])signature.Clone();
        tampered[0] ^= 0x01; // R
        Assert.False(Ed448.Verify(publicKey, message, tampered));

        tampered = (byte[])signature.Clone();
        tampered[60] ^= 0x01; // S
        Assert.False(Ed448.Verify(publicKey, message, tampered));

        Assert.False(Ed448.Verify(publicKey, "ed448 round tripX"u8.ToArray(), signature));
    }

    #region GeneratePublicKey Tests

    [Theory]
    [MemberData(nameof(Rfc8032Vectors))]
    public void GeneratePublicKey_Rfc8032Vector_GivesPublishedPublicKey(
        string secretKeyHex,
        string publicKeyHex,
        string messageHex,
        string signatureHex
    )
    {
        _ = messageHex;
        _ = signatureHex;
        var secretKey = Hex(secretKeyHex);
        var expected = Hex(publicKeyHex);
        var actual = new byte[57];

        Ed448.GeneratePublicKey(secretKey, actual);

        Assert.Equal(expected, actual);
    }

    #endregion

    #region Sign Tests

    [Theory]
    [MemberData(nameof(Rfc8032Vectors))]
    public void Sign_Rfc8032Vector_GivesPublishedSignature(
        string secretKeyHex,
        string publicKeyHex,
        string messageHex,
        string signatureHex
    )
    {
        _ = publicKeyHex;
        var secretKey = Hex(secretKeyHex);
        var message = Hex(messageHex);
        var expected = Hex(signatureHex);
        var actual = new byte[114];

        Ed448.Sign(secretKey, message, actual);

        Assert.Equal(expected, actual);
    }

    #endregion

    #region Verify Tests

    [Theory]
    [MemberData(nameof(Rfc8032Vectors))]
    public void Verify_Rfc8032Vector_AcceptsPublishedSignature(
        string secretKeyHex,
        string publicKeyHex,
        string messageHex,
        string signatureHex
    )
    {
        _ = secretKeyHex;
        var publicKey = Hex(publicKeyHex);
        var message = Hex(messageHex);
        var signature = Hex(signatureHex);

        var actual = Ed448.Verify(publicKey, message, signature);

        Assert.True(actual);
    }

    #endregion
}
