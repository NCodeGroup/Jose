// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves the ECDH + AES key wrap recipients against RFC 9052 Appendices C.3.3 and C.5.4 and the cose-wg
/// <c>ecdh-wrap-examples</c>: each decrypts or verifies as published (ADR-1743).
/// </summary>
public sealed class EcdhWrapSpecificationExampleTests
{
    // The sender key of C.3.3, from the cose-wg KeySet.txt.
    private const string PeregrinX =
        "98F50A4FF6C05861C8860D13A638EA56C3F5AD7590BBFBF054E1C7B4D91D6280";
    private const string PeregrinY =
        "F01400B089867804B8E9FC96C3932161F1934F4223069170D924B7E03BF822BB";

    private const string C33ExternalAad = "0011BBCC22DD44EE55FF660077";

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
}
