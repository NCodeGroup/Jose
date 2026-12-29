// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves the direct ECDH + HKDF recipients against published <c>COSE_Encrypt</c> and <c>COSE_Mac</c> examples: each
/// decrypts or verifies as published, and RFC 9052 C.5.2, which draws no ephemeral key, is written again byte for byte.
/// </summary>
public sealed class EcdhSpecificationExampleTests
{
    // The P-256 key peregrin.took@tuckborough.example of the cose-wg KeySet.txt.
    private const string PeregrinX =
        "98F50A4FF6C05861C8860D13A638EA56C3F5AD7590BBFBF054E1C7B4D91D6280";
    private const string PeregrinY =
        "F01400B089867804B8E9FC96C3932161F1934F4223069170D924B7E03BF822BB";
    private const string PeregrinD =
        "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3";

    // The PartyU nonce RFC 9052 C.5.2 publishes.
    private const string C52Nonce =
        "4D8553E7E74F3C6A3A9DD3EF286A8195CBF8A23D19558CCFEC7D34B824F42D92BD06BD2C7F0271F0214E141FB779AE2856ABF585A58368B017E7F2A9E5CE4DB5";

    // The static key id (-3) and key id (4) entries of the recipient header map of C.5.2.
    private const string PeregrinEntry =
        "225821706572656772696E2E746F6F6B407475636B626F726F7567682E6578616D706C65";
    private const string MeriadocEntry =
        "0458246D65726961646F632E6272616E64796275636B406275636B6C616E642E6578616D706C65";

    private const string Meriadoc = "meriadoc.brandybuck@buckland.example";
    private const string Peregrin = "peregrin.took@tuckborough.example";

    /// <summary>
    /// The content encryption algorithm AES-GCM with a 128-bit key, which the <c>-01</c> examples name.
    /// </summary>
    private const int A128 = CoseAlgorithmIdentifiers.A128Gcm;

    /// <summary>
    /// The content encryption algorithm AES-GCM with a 256-bit key, which the <c>-02</c> examples name.
    /// </summary>
    private const int A256 = CoseAlgorithmIdentifiers.A256Gcm;

    #region Decrypt Tests

    /// <summary>
    /// Proves that each published direct ECDH <c>COSE_Encrypt</c> over P-256 or P-521 decrypts with its recipient's
    /// private key under the key identifier the message names.
    /// </summary>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <param name="keyName">The recipient's key, a name of <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="algorithm">The content encryption algorithm the message names.</param>
    [Theory]
    [InlineData(CoseVectors.Rfc9052C31Encrypt, SpecificationExampleKeys.Meriadoc, A128)]
    [InlineData(CoseVectors.CountersignedEncrypt, SpecificationExampleKeys.Meriadoc, A128)]
    [InlineData(CoseVectors.CoseWgP256Hkdf25601, SpecificationExampleKeys.Meriadoc, A128)]
    [InlineData(CoseVectors.CoseWgP256Hkdf25602, SpecificationExampleKeys.Meriadoc, A256)]
    [InlineData(CoseVectors.CoseWgP256Hkdf51201, SpecificationExampleKeys.Meriadoc, A128)]
    [InlineData(CoseVectors.CoseWgP256Hkdf51202, SpecificationExampleKeys.Meriadoc, A256)]
    [InlineData(CoseVectors.CoseWgP256SsHkdf25601, SpecificationExampleKeys.Meriadoc, A128)]
    [InlineData(CoseVectors.CoseWgP256SsHkdf25602, SpecificationExampleKeys.Meriadoc, A256)]
    [InlineData(CoseVectors.CoseWgP256SsHkdf51201, SpecificationExampleKeys.Meriadoc, A128)]
    [InlineData(CoseVectors.CoseWgP256SsHkdf51202, SpecificationExampleKeys.Meriadoc, A256)]
    [InlineData(CoseVectors.CoseWgP521Hkdf25601, SpecificationExampleKeys.Bilbo, A128)]
    [InlineData(CoseVectors.CoseWgP521Hkdf25602, SpecificationExampleKeys.Bilbo, A256)]
    [InlineData(CoseVectors.CoseWgP521Hkdf51201, SpecificationExampleKeys.Bilbo, A128)]
    [InlineData(CoseVectors.CoseWgP521Hkdf51202, SpecificationExampleKeys.Bilbo, A256)]
    [InlineData(CoseVectors.CoseWgP521SsHkdf25601, SpecificationExampleKeys.Bilbo, A128)]
    [InlineData(CoseVectors.CoseWgP521SsHkdf25602, SpecificationExampleKeys.Bilbo, A256)]
    [InlineData(CoseVectors.CoseWgP521SsHkdf51201, SpecificationExampleKeys.Bilbo, A128)]
    [InlineData(CoseVectors.CoseWgP521SsHkdf51202, SpecificationExampleKeys.Bilbo, A256)]
    public async Task Decrypt_PublishedExample_ReturnsThePlaintext(
        string message,
        string keyName,
        int algorithm
    )
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(host, keyName, Meriadoc);

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                ValidKeyDistributionAlgorithms =
                [
                    CoseAlgorithmIdentifiers.EcdhEsHkdf256,
                    CoseAlgorithmIdentifiers.EcdhEsHkdf512,
                    CoseAlgorithmIdentifiers.EcdhSsHkdf256,
                    CoseAlgorithmIdentifiers.EcdhSsHkdf512,
                ],
                Keys = [key],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    /// <summary>
    /// Proves that the cose-wg X25519 ECDH-ES example decrypts with the private key <c>X25519-1</c>.
    /// </summary>
    [Fact]
    public async Task Decrypt_X25519Ephemeral_ReturnsThePlaintext()
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(
            host,
            SpecificationExampleKeys.X25519One,
            "X25519-1"
        );

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(CoseVectors.CoseWgX25519HkdfDirect),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [A128],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhEsHkdf256],
                Keys = [key],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(A128, decrypted.Algorithm.Identifier);
    }

    /// <summary>
    /// Proves that the cose-wg X25519 ECDH-SS example, which names its sender's static key by the key id
    /// <c>X25519-alice</c>, decrypts with the private key <c>X25519-bob</c> and that sender key.
    /// </summary>
    [Fact]
    public async Task Decrypt_X25519StaticKeyId_ReturnsThePlaintext()
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(
            host,
            SpecificationExampleKeys.X25519Bob,
            "X25519-bob"
        );
        var senderKey = SpecificationExampleKeys.Create(
            host,
            SpecificationExampleKeys.X25519Alice,
            "X25519-alice"
        );

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(CoseVectors.CoseWgX25519SsHkdfDirect),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [A128],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhSsHkdf256],
                Keys = [key],
                SenderKeys = [senderKey],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(A128, decrypted.Algorithm.Identifier);
    }

    /// <summary>
    /// Proves that the cose-wg X25519 ECDH-SS example fails with <c>decryption_failed</c> when the parameters accept no
    /// sender key with the key id it names, as an ECDH-SS recipient from an unknown sender does.
    /// </summary>
    [Fact]
    public async Task Decrypt_X25519StaticKeyIdWithoutSenderKey_FailsDecryption()
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(
            host,
            SpecificationExampleKeys.X25519Bob,
            "X25519-bob"
        );

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(
                CoseTestKeys.Hex(CoseVectors.CoseWgX25519SsHkdfDirect),
                new CoseDecryptionParameters
                {
                    ValidAlgorithms = [A128],
                    ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhSsHkdf256],
                    Keys = [key],
                }
            )
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    #endregion

    #region Verify Tests

    /// <summary>
    /// Proves that each published direct ECDH <c>COSE_Mac</c>, the <c>-03</c> examples, verifies with its recipient's
    /// private key under the key identifier the message names.
    /// </summary>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <param name="keyName">The recipient's key, a name of <see cref="SpecificationExampleKeys"/>.</param>
    [Theory]
    [InlineData(CoseVectors.CoseWgP256Hkdf25603, SpecificationExampleKeys.Meriadoc)]
    [InlineData(CoseVectors.CoseWgP256Hkdf51203, SpecificationExampleKeys.Meriadoc)]
    [InlineData(CoseVectors.CoseWgP256SsHkdf25603, SpecificationExampleKeys.Meriadoc)]
    [InlineData(CoseVectors.CoseWgP256SsHkdf51203, SpecificationExampleKeys.Meriadoc)]
    [InlineData(CoseVectors.CoseWgP521Hkdf25603, SpecificationExampleKeys.Bilbo)]
    [InlineData(CoseVectors.CoseWgP521Hkdf51203, SpecificationExampleKeys.Bilbo)]
    [InlineData(CoseVectors.CoseWgP521SsHkdf25603, SpecificationExampleKeys.Bilbo)]
    [InlineData(CoseVectors.CoseWgP521SsHkdf51203, SpecificationExampleKeys.Bilbo)]
    public async Task Verify_PublishedExample_ReturnsTheContent(string message, string keyName)
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(host, keyName, Meriadoc);

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(message),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha512],
                ValidKeyDistributionAlgorithms =
                [
                    CoseAlgorithmIdentifiers.EcdhEsHkdf256,
                    CoseAlgorithmIdentifiers.EcdhEsHkdf512,
                    CoseAlgorithmIdentifiers.EcdhSsHkdf256,
                    CoseAlgorithmIdentifiers.EcdhSsHkdf512,
                ],
                Keys = [key],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), verified.Content.ToArray());
        Assert.Equal(CoseAlgorithmIdentifiers.HmacSha512, verified.Algorithm.Identifier);
    }

    [Fact]
    public async Task Verify_C52_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var recipientKey = SpecificationExampleKeys.Create(
            host,
            SpecificationExampleKeys.Meriadoc,
            Meriadoc
        );
        var senderKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            PeregrinX,
            PeregrinY,
            keyId: Peregrin
        );

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C52Mac),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhSsHkdf256],
                Keys = [recipientKey],
                SenderKeys = [senderKey],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), verified.Content.ToArray());
        Assert.Equal(CoseAlgorithmIdentifiers.HmacSha256, verified.Algorithm.Identifier);
    }

    #endregion

    #region EncodeMac Tests

    [Fact]
    public async Task EncodeMac_C52_ProducesThePublishedBytes()
    {
        var random = new QueueRandomSource();
        random.Enqueue(C52Nonce);
        await using var host = new CoseTestHost(randomSource: random);
        var recipientKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            SpecificationExampleKeys.MeriadocX,
            SpecificationExampleKeys.MeriadocY,
            keyId: Meriadoc
        );
        var senderKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            PeregrinX,
            PeregrinY,
            PeregrinD,
            Peregrin
        );
        var recipients = new CoseRecipients(
            CoseAlgorithms.HmacSha256,
            [
                new CoseRecipient(new(recipientKey, CoseAlgorithms.EcdhSsHkdf256))
                {
                    SenderKey = senderKey,
                },
            ]
        );

        var encoded = host.Serializer.EncodeMac(
            SpecificationExampleContent.Create(),
            recipients,
            new CoseEncodingParameters()
        );

        // The package writes a header map in the deterministic order of RFC 8949 §4.2.1, so the key id (4) comes
        // before the static key id (-3), which C.5.2 writes the other way round; every other byte, the tag included,
        // is the published one.
        var expected = CoseVectors.Rfc9052C52Mac.Replace(
            PeregrinEntry + MeriadocEntry,
            MeriadocEntry + PeregrinEntry,
            StringComparison.Ordinal
        );
        Assert.NotEqual(CoseVectors.Rfc9052C52Mac, expected);
        Assert.Equal(
            expected,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion
}
