// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves the ECDH + AES key wrap recipients against RFC 9052 Appendices C.3.3 and C.5.4 and the cose-wg
/// <c>ecdh-wrap-examples</c>: each decrypts or verifies as published (ADR-1743), C.3.3 and each ECDH-ES file is written
/// again from its published content key, IV and ephemeral key, and each ECDH-SS file from its content key, IV and
/// sender key in every byte but the nonce the writer adds and the wrapped key that nonce changes (ADR-1747).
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

    // The sender keys of the ECDH-SS files, which each file's sender_key gives without a key id.
    private const string StaticP256X =
        "EDCBD809C754DB6582C16D6D65747C8AECC92D619C778EB17F13B55C9B3E48F5";
    private const string StaticP256Y =
        "0F38495E0CFD448E93B1E366C047CBA0D567B3C526BCE36C3F3403A29D9D2A8A";
    private const string StaticP256D =
        "52AAF87DACBFA9843293070D081D9E7E3FCD15A411450FBA7C7666EFADE3B79C";
    private const string StaticP521X =
        "00F3F5B480B5132DBFFF869E920D3A9E27292B7BAF4042D7EC73DA6545D87F6A9DF9809866547B2FA46A5B40A21A336FF6EC89E6CAF17516FF4ADF3BA706DF671E01";
    private const string StaticP521Y =
        "01031EEFEC44BB9B38F6C2E2157206B18E0556003115EE875B59D3DECA8E72A82416CD3F63B7D6A4390018B7353A0DD0AA6B7BFBCFBB7747D35B59CDB5FE5126A74C";
    private const string StaticP521D =
        "01FF48B111A54FA03E88F060692BA48F207A0342CFE864DCC3DC0EF9EEF5C947CC6DBF5824C9E3605AB50C18E3BF1132237E668CFFA4D75E705B4ABD2F160FBE546D";

    // The PartyU nonce the tests give the writer for an ECDH-SS recipient, 64 bytes, the size it draws.
    private const string StaticNonce =
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F";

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

    /// <summary>
    /// Gets each ECDH-SS file with the content key its <c>rng_stream</c> publishes, the same content key as the ECDH-ES file
    /// of the same curve, size and number.
    /// </summary>
    public static TheoryData<string, string> StaticExamples { get; } =
        new()
        {
            { "CoseWgP256SsWrap12801", "B2353161740AACF1F7163647984B522A" },
            {
                "CoseWgP256SsWrap12802",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413"
            },
            {
                "CoseWgP256SsWrap12803",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852ABCA4C9227ACD61EF964FD23C019452B"
            },
            { "CoseWgP256SsWrap19201", "B2353161740AACF1F7163647984B522A" },
            {
                "CoseWgP256SsWrap19202",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413"
            },
            {
                "CoseWgP256SsWrap19203",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852ABCA4C9227ACD61EF964FD23C019452B"
            },
            { "CoseWgP256SsWrap25601", "B2353161740AACF1F7163647984B522A" },
            {
                "CoseWgP256SsWrap25602",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413"
            },
            {
                "CoseWgP256SsWrap25603",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852AE66183B507368707ACC0A825C900826"
            },
            { "CoseWgP521SsWrap12801", "B2353161740AACF1F7163647984B522A" },
            {
                "CoseWgP521SsWrap12802",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413"
            },
            {
                "CoseWgP521SsWrap12803",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852C2772BFB570B2D11D2CD3C5B6888AFEF"
            },
            { "CoseWgP521SsWrap19201", "B2353161740AACF1F7163647984B522A" },
            {
                "CoseWgP521SsWrap19202",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413"
            },
            {
                "CoseWgP521SsWrap19203",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E8852C2772BFB570B2D11D2CD3C5B6888AFEF"
            },
            { "CoseWgP521SsWrap25601", "B2353161740AACF1F7163647984B522A" },
            {
                "CoseWgP521SsWrap25602",
                "B2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413"
            },
            {
                "CoseWgP521SsWrap25603",
                "02D1F7E6F26C43D4868D87CEB2353161740AACF1F7163647984B522A848DF1C3C9CF4DF2FE6C632BF7886413F76E88522CD81CA6C3B47139724AD1D4309098EC"
            },
        };

    private static byte[] Vector(string name) =>
        typeof(CoseVectors).GetField(name)?.GetRawConstantValue() is string value
            ? CoseTestKeys.Hex(value)
            : throw new InvalidOperationException($"No vector {name}.");

    /// <summary>Creates the sender key of the ECDH-SS files of a curve, with its private half and no key id.</summary>
    private static SecretKey CreateStaticSender(CoseTestHost host, bool isP256)
    {
        if (isP256)
            return CoseTestKeys.CreateEcP256(
                host.KeyFactory,
                StaticP256X,
                StaticP256Y,
                StaticP256D
            );

        using var key = ECDsa.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP521,
                Q = new ECPoint
                {
                    X = CoseTestKeys.Hex(StaticP521X),
                    Y = CoseTestKeys.Hex(StaticP521Y),
                },
                D = CoseTestKeys.Hex(StaticP521D),
            }
        );
        return host.KeyFactory.CreateEcc(new KeyMetadata(), key);
    }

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

    [Theory]
    [MemberData(nameof(StaticExamples))]
    public async Task Encode_StaticExample_DiffersOnlyInTheNonceAndTheWrappedKeyAndDecryptsOrVerifies(
        string name,
        string contentKey
    )
    {
        var isMac = name.EndsWith("03", StringComparison.Ordinal);
        var isP256 = name.StartsWith("CoseWgP256", StringComparison.Ordinal);
        var random = new QueueRandomSource();
        random.Enqueue(contentKey);
        random.Enqueue(StaticNonce);
        if (!isMac)
            random.Enqueue(Iv);
        await using var host = new CoseTestHost(randomSource: random);
        var keyName = isP256 ? SpecificationExampleKeys.Meriadoc : SpecificationExampleKeys.Bilbo;
        var recipientKey = SpecificationExampleKeys.Create(host, keyName, Meriadoc);
        var keyWrap = name.Substring(name.Length - 5, 3) switch
        {
            "128" => CoseAlgorithms.EcdhSsA128Kw,
            "192" => CoseAlgorithms.EcdhSsA192Kw,
            _ => CoseAlgorithms.EcdhSsA256Kw,
        };
        var contentAlgorithm =
            isMac ? CoseAlgorithms.HmacSha512
            : name.EndsWith("01", StringComparison.Ordinal) ? CoseAlgorithms.A128Gcm
            : CoseAlgorithms.A256Gcm;
        var recipients = new CoseRecipients(
            contentAlgorithm,
            [
                new CoseRecipient(new(recipientKey, keyWrap))
                {
                    SenderKey = CreateStaticSender(host, isP256),
                },
            ]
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

        // The writer draws a PartyU nonce (-22) for each ECDH-SS recipient that has neither a salt nor a nonce
        // (ADR-1743 decision 5), which the files lack, and the nonce is part of the context the key-encryption key is
        // derived over, so the wrapped content key that ends the message differs. Every other byte is the published one,
        // once the recipient's header map and the sender's static key (-2) are in the deterministic order of RFC 8949
        // §4.2.1: the key id (4) before the static key, and kty (1) first in the static key.
        var curve = isP256 ? "2001" : "2003";
        var coordinate = isP256 ? "5820" : "5842";
        var x = coordinate + (isP256 ? StaticP256X : StaticP521X);
        var y = coordinate + (isP256 ? StaticP256Y : StaticP521Y);
        var published = BinaryTextEncoding.EncodeToString(Vector(name), BinaryTextFormat.HexUpper);
        var expected = published.Replace(
            "A221A4" + curve + "21" + x + "22" + y + "0102" + MeriadocEntry,
            "A3"
                + MeriadocEntry
                + "21A40102"
                + curve
                + "21"
                + x
                + "22"
                + y
                + "355840"
                + StaticNonce,
            StringComparison.Ordinal
        );
        Assert.NotEqual(published, expected);
        var actual = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        // The wrapped content key is the content key plus the 8-byte integrity block of the key wrap, in hex characters.
        const int keyWrapIntegrityHexLength = 16;
        var wrappedKeyLength = contentKey.Length + keyWrapIntegrityHexLength;
        var expectedHead = expected[..^wrappedKeyLength];
        var actualHead = actual[..^wrappedKeyLength];
        var expectedWrappedKey = expected[^wrappedKeyLength..];
        var actualWrappedKey = actual[^wrappedKeyLength..];
        Assert.Equal(expected.Length, actual.Length);
        Assert.Equal(expectedHead, actualHead);
        Assert.NotEqual(expectedWrappedKey, actualWrappedKey);
        Assert.Equal(0, random.Remaining);

        // The message the writer wrote decrypts or verifies with the recipient's key alone, as the files do.
        var content = isMac
            ? host
                .Serializer.Verify(
                    encoded,
                    new CoseVerificationParameters
                    {
                        ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha512],
                        ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                        Keys = [recipientKey],
                    }
                )
                .Content
            : host
                .Serializer.Decrypt(
                    encoded,
                    new CoseDecryptionParameters
                    {
                        ValidAlgorithms = [A128, A256],
                        ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                        Keys = [recipientKey],
                    }
                )
                .Content;
        Assert.Equal(SpecificationExampleContent.Create(), content.ToArray());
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
