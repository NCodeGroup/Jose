// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves the ECDH + AES key wrap recipients against RFC 9052 Appendices C.3.3 and C.5.4 and the cose-wg
/// <c>ecdh-wrap-examples</c>: each decrypts or verifies as published (ADR-1743), and C.3.3 and each ECDH-ES file is
/// written again from its published content key, IV and ephemeral key.
/// </summary>
public sealed class EcdhWrapSpecificationExampleTests
{
    // The sender key of C.3.3, from the cose-wg KeySet.txt.
    private const string PeregrinX =
        "98F50A4FF6C05861C8860D13A638EA56C3F5AD7590BBFBF054E1C7B4D91D6280";
    private const string PeregrinY =
        "F01400B089867804B8E9FC96C3932161F1934F4223069170D924B7E03BF822BB";

    private const string PeregrinD =
        "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3";

    private const string C33ExternalAad = "0011BBCC22DD44EE55FF660077";

    // The content key and the IV C.3.3 publishes, and its PartyU nonce.
    private const string C33ContentKey = "B2353161740AACF1F7163647984B522A";
    private const string C33Nonce = "0101";

    // The IV every COSE_Encrypt file of ecdh-wrap-examples publishes; C.3.3 publishes it too.
    private const string Iv = "02D1F7E6F26C43D4868D87CE";

    // The recipient's key id entry, label 4, that each ECDH-ES file writes after its ephemeral key, label -1.
    private const string MeriadocEntry =
        "0458246D65726961646F632E6272616E64796275636B406275636B6C616E642E6578616D706C65";

    // The start of an ECDH-ES recipient's unprotected map: two entries, the ephemeral key (-1) first, an EC2 key.
    private const string EphemeralKeyStart = "A220A40102";

    // The static key id entry, label -3, that C.3.3 writes before the key id entry.
    private const string PeregrinEntry =
        "225821706572656772696E2E746F6F6B407475636B626F726F7567682E6578616D706C65";

    private const string Meriadoc = "meriadoc.brandybuck@buckland.example";
    private const string Peregrin = "peregrin.took@tuckborough.example";
    private const string Bilbo = "bilbo.baggins@hobbiton.example";
    private const int A128 = CoseAlgorithmIdentifiers.A128Gcm;
    private const int A256 = CoseAlgorithmIdentifiers.A256Gcm;

    private static int[] KeyDistributionAlgorithms { get; } =
    [
        CoseAlgorithmIdentifiers.EcdhEsA128Kw,
        CoseAlgorithmIdentifiers.EcdhEsA192Kw,
        CoseAlgorithmIdentifiers.EcdhEsA256Kw,
        CoseAlgorithmIdentifiers.EcdhSsA128Kw,
        CoseAlgorithmIdentifiers.EcdhSsA192Kw,
        CoseAlgorithmIdentifiers.EcdhSsA256Kw,
    ];

    private static CoseDecryptionParameters C33Parameters(
        CoseTestHost host,
        params SecretKey[] senderKeys
    ) =>
        new()
        {
            ValidAlgorithms = [A128],
            ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
            Keys =
            [
                SpecificationExampleKeys.Create(host, SpecificationExampleKeys.Meriadoc, Meriadoc),
            ],
            SenderKeys = senderKeys,
            ExternalAad = CoseTestKeys.Hex(C33ExternalAad),
        };

    /// <summary>Gets the constants of the -01 and -02 files, or of the -03 files, with each file's recipient key.</summary>
    private static TheoryData<string, string> Examples(params string[] numbers)
    {
        var data = new TheoryData<string, string>();
        foreach (var curve in new[] { "256", "521" })
        foreach (var kind in new[] { "", "Ss" })
        foreach (var size in new[] { "128", "192", "256" })
        foreach (var number in numbers)
            data.Add(
                $"CoseWgP{curve}{kind}Wrap{size}{number}",
                curve == "256" ? SpecificationExampleKeys.Meriadoc : SpecificationExampleKeys.Bilbo
            );
        return data;
    }

    public static TheoryData<string, string> EncryptExamples => Examples("01", "02");

    public static TheoryData<string, string> MacExamples => Examples("03");

    /// <summary>
    /// Gets each ECDH-ES file with the content key and the ephemeral private key its <c>rng_stream</c> publishes; a P-521
    /// key is the stream's 66 bytes with the 7 bits above the curve's 521 cleared, as the files' generator draws it.
    /// </summary>
    public static TheoryData<string, string, string> EphemeralExamples { get; } =
        new()
        {
            {
                "CoseWgP256Wrap12801",
                "B2353161740AACF1F7163647984B522A",
                "848DF1C3C9CF4DF2FE6C632BF7886413F76E885255273703EE32E5A427A34F7B"
            },
            {
                "CoseWgP256Wrap12802",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413",
                "F76E885204AD6271793AF0514E08180849BF20DFFA649BB0E506442C0CAD1077"
            },
            {
                "CoseWgP256Wrap12803",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852ABCA4C9227ACD61EF964FD23C019452B",
                "CB9262857873CC8F75DAC024720B6E32450B8EE6EC23EE372F8A114BAD37557A"
            },
            {
                "CoseWgP256Wrap19201",
                "B2353161740AACF1F7163647984B522A",
                "848DF1C3C9CF4DF2FE6C632BF7886413F76E885255273703EE32E5A427A34F7B"
            },
            {
                "CoseWgP256Wrap19202",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413",
                "F76E885204AD6271793AF0514E08180849BF20DFFA649BB0E506442C0CAD1077"
            },
            {
                "CoseWgP256Wrap19203",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852ABCA4C9227ACD61EF964FD23C019452B",
                "CB9262857873CC8F75DAC024720B6E32450B8EE6EC23EE372F8A114BAD37557A"
            },
            {
                "CoseWgP256Wrap25601",
                "B2353161740AACF1F7163647984B522A",
                "848DF1C3C9CF4DF2FE6C632BF7886413F76E885271BD8DC2D289F4559A52462A"
            },
            {
                "CoseWgP256Wrap25602",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413",
                "F76E88525495A78CC7BD0D413C4AD5E2E3602BAB795B6B40F00C872B3B90308C"
            },
            {
                "CoseWgP256Wrap25603",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852AE66183B507368707ACC0A825C900826",
                "AB446CBBDB9D1BF1A4532EC5EA347D152A3BA27958A7A9199EDF9AE0702F664E"
            },
            {
                "CoseWgP521Wrap12801",
                "B2353161740AACF1F7163647984B522A",
                "008DF1C3C9CF4DF2FE6C632BF7886413F76E88526B37FD0B58734CA925A389AD361ECEF28358CFDC1CA6D690CF1964458D425A7A4EE4D931EC070638E4E78E89A5A4"
            },
            {
                "CoseWgP521Wrap12802",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413",
                "016E885238FB137F6C20764D89E26452937675B5E3B4E89FD3534E1ABAF69C65CFE0670274670708AC607C6782DADF86EE06A82C499EFD468F929D9D9DD1041CF436"
            },
            {
                "CoseWgP521Wrap12803",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852C2772BFB570B2D11D2CD3C5B6888AFEF",
                "015B85262CF0883057ECE28A42963624FB1FB757DF852E7CD950CB00B208FDC56D8BFC4AFFF671B58BC10E4533680C9EC877F47BF8547450C539ADF3F1611D32A01D"
            },
            {
                "CoseWgP521Wrap19201",
                "B2353161740AACF1F7163647984B522A",
                "008DF1C3C9CF4DF2FE6C632BF7886413F76E88526B37FD0B58734CA925A389AD361ECEF28358CFDC1CA6D690CF1964458D425A7A4EE4D931EC070638E4E78E89A5A4"
            },
            {
                "CoseWgP521Wrap19202",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413",
                "016E885238FB137F6C20764D89E26452937675B5E3B4E89FD3534E1ABAF69C65CFE0670274670708AC607C6782DADF86EE06A82C499EFD468F929D9D9DD1041CF436"
            },
            {
                "CoseWgP521Wrap19203",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852C2772BFB570B2D11D2CD3C5B6888AFEF",
                "015B85262CF0883057ECE28A42963624FB1FB757DF852E7CD950CB00B208FDC56D8BFC4AFFF671B58BC10E4533680C9EC877F47BF8547450C539ADF3F1611D32A01D"
            },
            {
                "CoseWgP521Wrap25601",
                "B2353161740AACF1F7163647984B522A",
                "008DF1C3C9CF4DF2FE6C632BF7886413F76E885252908DF901D1581A045444DD996E1704B9B63082660901A9B9CD87AACB7113A9074A5F38437E72D2B3CE022FBF1F"
            },
            {
                "CoseWgP521Wrap25602",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413",
                "016E88527FAC271A4C7EA34B7E28D7BBB54C682BED7A512C9CC879517ADCF0FA768E90A571D2223BFCA3FD8C32D1217D9ECAE1CB4B8B8F207B6C5929F842D569B262"
            },
            {
                "CoseWgP521Wrap25603",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E88522CD81CA6C3B47139724AD1D4309098EC",
                "01C70DA0D03E20786B0770D600EC08B2E95C4F5881CFC4EE91F5D502ED4CF810A3C1233527CD2E77C78B912CCC8E31D1E5F45FDD43CC61C25037CF53EBFCEC7A496B"
            },
        };

    private static byte[] Vector(string name) =>
        typeof(CoseVectors).GetField(name)?.GetRawConstantValue() is string value
            ? CoseTestKeys.Hex(value)
            : throw new InvalidOperationException($"No vector {name}.");

    [Theory]
    [MemberData(nameof(EncryptExamples))]
    public async Task Decrypt_PublishedExample_ReturnsThePlaintext(string name, string keyName)
    {
        await using var host = new CoseTestHost();

        var decrypted = host.Serializer.Decrypt(
            Vector(name),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [A128, A256],
                ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                Keys = [SpecificationExampleKeys.Create(host, keyName, Meriadoc)],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(
            name.EndsWith("01", StringComparison.Ordinal) ? A128 : A256,
            decrypted.Algorithm.Identifier
        );
    }

    [Theory]
    [MemberData(nameof(MacExamples))]
    public async Task Verify_PublishedExample_ReturnsTheContent(string name, string keyName)
    {
        await using var host = new CoseTestHost();

        var verified = host.Serializer.Verify(
            Vector(name),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha512],
                ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                Keys = [SpecificationExampleKeys.Create(host, keyName, Meriadoc)],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), verified.Content.ToArray());
    }

    [Fact]
    public async Task Decrypt_C33_ReturnsThePlaintext()
    {
        await using var host = new CoseTestHost();
        var sender = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            PeregrinX,
            PeregrinY,
            keyId: Peregrin
        );

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C33Encrypt),
            C33Parameters(host, sender)
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Decrypt_C33WithoutSenderKey_FailsDecryption()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(
                CoseTestKeys.Hex(CoseVectors.Rfc9052C33Encrypt),
                C33Parameters(host)
            )
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Fact]
    public async Task Verify_C54_VerifiesThroughTheEcdhRecipient()
    {
        await using var host = new CoseTestHost();

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C54MultiRecipientMac),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
                ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                Keys =
                [
                    SpecificationExampleKeys.Create(host, SpecificationExampleKeys.Bilbo, Bilbo),
                ],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), verified.Content.ToArray());
    }

    #region Encode Tests

    [Theory]
    [MemberData(nameof(EphemeralExamples))]
    public async Task Encode_EphemeralExample_ProducesThePublishedBytes(
        string name,
        string contentKey,
        string ephemeralKey
    )
    {
        var isMac = name.EndsWith("03", StringComparison.Ordinal);
        var isP256 = name.StartsWith("CoseWgP256", StringComparison.Ordinal);
        var random = new QueueRandomSource();
        random.Enqueue(contentKey);
        if (!isMac)
            random.Enqueue(Iv);
        var ephemeral = new ECParameters
        {
            Curve = isP256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP521,
            D = CoseTestKeys.Hex(ephemeralKey),
        };
        await using var host = new CoseTestHost(randomSource: random, ephemeralKey: ephemeral);
        var keyName = isP256 ? SpecificationExampleKeys.Meriadoc : SpecificationExampleKeys.Bilbo;
        var recipientKey = SpecificationExampleKeys.Create(host, keyName, Meriadoc);
        var keyWrap = name.Substring(name.Length - 5, 3) switch
        {
            "128" => CoseAlgorithms.EcdhEsA128Kw,
            "192" => CoseAlgorithms.EcdhEsA192Kw,
            _ => CoseAlgorithms.EcdhEsA256Kw,
        };
        var contentAlgorithm =
            isMac ? CoseAlgorithms.HmacSha512
            : name.EndsWith("01", StringComparison.Ordinal) ? CoseAlgorithms.A128Gcm
            : CoseAlgorithms.A256Gcm;
        var recipients = new CoseRecipients(
            contentAlgorithm,
            [new CoseRecipient(new(recipientKey, keyWrap))]
        );

        var encoded = isMac
            ? host.Serializer.EncodeMac(
                SpecificationExampleContent.Create(),
                recipients,
                new CoseEncodingParameters()
            )
            : host.Serializer.EncodeEncrypt(
                SpecificationExampleContent.Create(),
                recipients,
                new CoseEncodingParameters()
            );

        // The package writes a header map in the deterministic order of RFC 8949 §4.2.1, so the key id (4) comes
        // before the ephemeral key (-1), which the files write the other way round; every other byte is the published
        // one.
        var published = BinaryTextEncoding.EncodeToString(Vector(name), BinaryTextFormat.HexUpper);
        var expected = published
            .Replace(MeriadocEntry, "", StringComparison.Ordinal)
            .Replace(
                EphemeralKeyStart,
                "A2" + MeriadocEntry + "20A40102",
                StringComparison.Ordinal
            );
        Assert.NotEqual(published, expected);
        Assert.Equal(
            expected,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    [Fact]
    public async Task Encode_C33_ProducesThePublishedBytes()
    {
        var random = new QueueRandomSource();
        random.Enqueue(C33ContentKey);
        random.Enqueue(Iv);
        await using var host = new CoseTestHost(randomSource: random);
        var recipientKey = SpecificationExampleKeys.Create(
            host,
            SpecificationExampleKeys.Meriadoc,
            Meriadoc
        );
        var senderKey = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            PeregrinX,
            PeregrinY,
            PeregrinD,
            Peregrin
        );
        var recipients = new CoseRecipients(
            CoseAlgorithms.A128Gcm,
            [
                new CoseRecipient(new(recipientKey, CoseAlgorithms.EcdhSsA128Kw))
                {
                    SenderKey = senderKey,
                    UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>
                    {
                        [CoseHeaderLabels.PartyUNonce] = CoseValue.FromByteString(
                            CoseTestKeys.Hex(C33Nonce)
                        ),
                    },
                },
            ]
        );

        var encoded = host.Serializer.EncodeEncrypt(
            SpecificationExampleContent.Create(),
            recipients,
            new CoseEncodingParameters { ExternalAad = CoseTestKeys.Hex(C33ExternalAad) }
        );

        // The package writes a header map in the deterministic order of RFC 8949 §4.2.1, so the key id (4) comes
        // before the static key id (-3), which C.3.3 writes the other way round; every other byte, the tag included,
        // is the published one.
        var expected = CoseVectors.Rfc9052C33Encrypt.Replace(
            PeregrinEntry + MeriadocEntry,
            MeriadocEntry + PeregrinEntry,
            StringComparison.Ordinal
        );
        Assert.NotEqual(CoseVectors.Rfc9052C33Encrypt, expected);
        Assert.Equal(
            expected,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion
}
