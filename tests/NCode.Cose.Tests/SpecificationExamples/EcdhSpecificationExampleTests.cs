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
    // The P-256 key meriadoc.brandybuck@buckland.example of the cose-wg KeySet.txt.
    private const string MeriadocX =
        "65EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108DE439C08551D";
    private const string MeriadocY =
        "1E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9EECD0084D19C";
    private const string MeriadocD =
        "AFF907C99F9AD3AAE6C4CDF21122BCE2BD68B5283E6907154AD911840FA208CF";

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

    #region Decrypt Tests

    [Theory]
    [InlineData(CoseVectors.Rfc9052C31Encrypt, CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseVectors.CountersignedEncrypt, CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseVectors.CoseWgP256Hkdf51202, CoseAlgorithmIdentifiers.A256Gcm)]
    public async Task Decrypt_PublishedExample_ReturnsThePlaintext(string message, int algorithm)
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            MeriadocX,
            MeriadocY,
            MeriadocD,
            "meriadoc.brandybuck@buckland.example"
        );

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                ValidKeyDistributionAlgorithms =
                [
                    CoseAlgorithmIdentifiers.EcdhEsHkdf256,
                    CoseAlgorithmIdentifiers.EcdhEsHkdf512,
                ],
                Keys = [key],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    #endregion

    #region Verify Tests

    [Fact]
    public async Task Verify_C52_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var recipientKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            MeriadocX,
            MeriadocY,
            MeriadocD,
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
            MeriadocX,
            MeriadocY,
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
