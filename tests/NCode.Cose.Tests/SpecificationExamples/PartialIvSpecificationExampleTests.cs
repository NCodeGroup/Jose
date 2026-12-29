// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves the Partial IV (RFC 9052 §3.1) against the examples that carry one: the cose-wg Examples
/// <c>aes-gcm-examples/aes-gcm-05.json</c>, a <c>COSE_Encrypt</c> with A128GCM, and RFC 9052 Appendix C.4.2, a
/// <c>COSE_Encrypt0</c> with AES-CCM-16-64-128. Each decrypts as published with the Base IV its unsent IV holds,
/// and encrypting the published plaintext again with that Base IV and the published Partial IV produces the
/// published bytes. <c>aes-gcm-05.json</c> also decrypts with a symmetric COSE_Key that carries its key and Base IV,
/// read by <c>ICoseKeyConverter.ReadSymmetricKey</c>. The tests register AES-CCM with a 64-bit tag, which
/// <c>AddCoseLibrary()</c> leaves to the application (ADR-1734).
/// </summary>
public sealed class PartialIvSpecificationExampleTests
{
    /// <summary>
    /// The Partial IV both examples carry.
    /// </summary>
    private const string PartialIv = "61A7";

    /// <summary>
    /// The Base IV of <c>aes-gcm-05.json</c>: its unsent 12-byte IV with the Partial IV's bytes zeroed.
    /// </summary>
    private const string AesGcmBaseIv = "89F52F65A1C5809300000000";

    /// <summary>
    /// The Base IV of RFC 9052 Appendix C.4.2: its unsent 13-byte IV with the Partial IV's bytes zeroed.
    /// </summary>
    private const string AesCcmBaseIv = "89F52F65A1C580930000000000";

    /// <summary>
    /// The key <c>our-secret2</c> of RFC 9052 Appendix C.4.
    /// </summary>
    private const string OurSecret2 = "849B5786457C1491BE3A76DCEA6C4271";

    /// <summary>
    /// A symmetric COSE_Key of the key <c>our-secret</c> of <c>aes-gcm-05.json</c>: <c>kty</c> 4 (Symmetric), the
    /// <c>kid</c> <c>our-secret</c>, the key value <c>k</c> and <c>Base IV</c> <see cref="AesGcmBaseIv"/>.
    /// </summary>
    // Hand-assembled from the our-secret key and the Base IV of the cose-wg aes-gcm-05.json example; the example
    // publishes no COSE_Key encoding.
    private const string OurSecretCoseKey =
        "A4"
        + "0104"
        + "024A6F75722D736563726574"
        + "2050849B57219DAE48DE646D07DBB533566E"
        + "054C89F52F65A1C5809300000000";

    /// <summary>
    /// Creates a test host that also registers AES-CCM-16-64-128 and draws from <paramref name="random"/>.
    /// </summary>
    /// <param name="random">The random source, or <c>null</c> for the default one.</param>
    /// <returns>The test host.</returns>
    private static CoseTestHost CreateHost(QueueRandomSource? random = null) =>
        new(randomSource: random, extraAlgorithms: [CoseAlgorithms.AesCcm16Tag64Key128]);

    /// <summary>
    /// Decrypts <c>aes-gcm-05.json</c> with its recipient's key and a Base IV.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="baseIv">The Base IV, in hexadecimal.</param>
    /// <returns>The decrypted message.</returns>
    private static CoseVerifiedMessage DecryptAesGcm(CoseTestHost host, string baseIv) =>
        host.Serializer.Decrypt(
            CoseTestKeys.Hex(CoseVectors.CoseWgAesGcm05),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.Direct],
                Keys =
                [
                    SpecificationExampleKeys.Create(
                        host,
                        SpecificationExampleKeys.Aes128,
                        "our-secret"
                    ),
                ],
                BaseIv = CoseTestKeys.Hex(baseIv),
            }
        );

    #region Decrypt Tests

    [Fact]
    public async Task Decrypt_AesGcmExampleWithItsBaseIv_ReturnsThePlaintext()
    {
        await using var host = CreateHost();

        var decrypted = DecryptAesGcm(host, AesGcmBaseIv);

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Decrypt_AesGcmExampleWithAnotherBaseIv_ThrowsDecryptionFailed()
    {
        await using var host = CreateHost();

        var exception = Assert.Throws<CoseException>(() =>
            DecryptAesGcm(host, "000000000000000000000000")
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Fact]
    public async Task Decrypt_AesGcmExampleWithItsCoseKey_ReturnsThePlaintext()
    {
        await using var host = CreateHost();
        var symmetricKey = host.KeyConverter.ReadSymmetricKey(CoseTestKeys.Hex(OurSecretCoseKey));

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(CoseVectors.CoseWgAesGcm05),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.Direct],
                Keys = [symmetricKey.SecretKey],
                BaseIv = symmetricKey.BaseIv,
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
    }

    [AesCcmFact]
    public async Task Decrypt_AesCcmExampleWithItsBaseIv_ReturnsThePlaintext()
    {
        await using var host = CreateHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, OurSecret2);

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C42Encrypt0),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.AesCcm16Tag64Key128],
                Keys = [key],
                BaseIv = CoseTestKeys.Hex(AesCcmBaseIv),
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
    }

    #endregion

    #region EncodeEncrypt Tests

    [Fact]
    public async Task EncodeEncrypt_AesGcmExample_ProducesThePublishedBytes()
    {
        var random = new QueueRandomSource();
        await using var host = CreateHost(random);
        var recipients = SpecificationExampleCredentials.CreateRecipients(
            host,
            SpecificationExampleKeys.Aes128,
            "our-secret",
            CoseAlgorithmIdentifiers.A128Gcm,
            CoseAlgorithmIdentifiers.Direct
        );

        var encoded = host.Serializer.EncodeEncrypt(
            SpecificationExampleContent.Create(),
            recipients,
            new CoseEncodingParameters
            {
                BaseIv = CoseTestKeys.Hex(AesGcmBaseIv),
                PartialIv = CoseTestKeys.Hex(PartialIv),
            }
        );

        Assert.Equal(
            CoseVectors.CoseWgAesGcm05,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion

    #region EncodeEncrypt0 Tests

    [AesCcmFact]
    public async Task EncodeEncrypt0_AesCcmExample_ProducesThePublishedBytes()
    {
        var random = new QueueRandomSource();
        await using var host = CreateHost(random);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, OurSecret2);

        var encoded = host.Serializer.EncodeEncrypt0(
            SpecificationExampleContent.Create(),
            new CoseCredentials(key, CoseAlgorithms.AesCcm16Tag64Key128),
            new CoseEncodingParameters
            {
                BaseIv = CoseTestKeys.Hex(AesCcmBaseIv),
                PartialIv = CoseTestKeys.Hex(PartialIv),
            }
        );

        Assert.Equal(
            CoseVectors.Rfc9052C42Encrypt0,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion
}
