// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves AES-CCM and ChaCha20/Poly1305 (RFC 9053 §4.2 and §4.3) against the <c>COSE_Encrypt0</c> examples and the
/// <c>COSE_Encrypt</c> examples with one direct recipient of the cose-wg Examples repository, and against RFC 9052
/// Appendix C.4.1: each decrypts as published, a tampered tag fails with <c>decryption_failed</c>, a recipient key of
/// another size fails with <c>key_not_found</c>, and since both algorithms are deterministic for a given nonce,
/// encrypting the published plaintext again with the published nonce produces the published bytes. The tests register
/// AES-CCM with a 64-bit tag, which <c>AddCoseLibrary()</c> leaves to the application (ADR-1734).
/// </summary>
public sealed class AeadSpecificationExampleTests
{
    /// <summary>
    /// The nonce of the AES-CCM examples whose length field is 16 bits, a 13-byte nonce.
    /// </summary>
    private const string AesCcm16Iv = "89F52F65A1C580933B5261A72F";

    /// <summary>
    /// The nonce of the AES-CCM examples whose length field is 64 bits, a 7-byte nonce.
    /// </summary>
    private const string AesCcm64Iv = "89F52F65A1C580";

    /// <summary>
    /// The nonce of RFC 9052 Appendix C.4.1.
    /// </summary>
    private const string Rfc9052C41Iv = "89F52F65A1C580933B5261A78C";

    /// <summary>
    /// The key <c>our-secret2</c> of RFC 9052 Appendix C.4.
    /// </summary>
    private const string OurSecret2 = "849B5786457C1491BE3A76DCEA6C4271";

    /// <summary>
    /// Gets the examples: the message and its algorithm.
    /// </summary>
    public static TheoryData<string, int> Examples { get; } =
        new()
        {
            { CoseVectors.CoseWgAesCcmEnc01, CoseAlgorithmIdentifiers.AesCcm16Tag64Key128 },
            { CoseVectors.CoseWgAesCcmEnc02, CoseAlgorithmIdentifiers.AesCcm16Tag128Key128 },
            { CoseVectors.CoseWgAesCcmEnc03, CoseAlgorithmIdentifiers.AesCcm64Tag64Key128 },
            { CoseVectors.CoseWgAesCcmEnc04, CoseAlgorithmIdentifiers.AesCcm64Tag128Key128 },
            { CoseVectors.CoseWgAesCcmEnc05, CoseAlgorithmIdentifiers.AesCcm16Tag64Key256 },
            { CoseVectors.CoseWgAesCcmEnc06, CoseAlgorithmIdentifiers.AesCcm16Tag128Key256 },
            { CoseVectors.CoseWgAesCcmEnc07, CoseAlgorithmIdentifiers.AesCcm64Tag64Key256 },
            { CoseVectors.CoseWgAesCcmEnc08, CoseAlgorithmIdentifiers.AesCcm64Tag128Key256 },
        };

    /// <summary>
    /// Gets the ChaCha20/Poly1305 example: the message and its algorithm.
    /// </summary>
    public static TheoryData<string, int> ChaChaExamples { get; } =
        new() { { CoseVectors.CoseWgChaChaPolyEnc01, CoseAlgorithmIdentifiers.ChaCha20Poly1305 } };

    /// <summary>
    /// Gets the AES-CCM <c>COSE_Encrypt</c> examples: the message and its algorithm.
    /// </summary>
    public static TheoryData<string, int> EncryptExamples { get; } =
        new()
        {
            { CoseVectors.CoseWgAesCcm01, CoseAlgorithmIdentifiers.AesCcm16Tag64Key128 },
            { CoseVectors.CoseWgAesCcm02, CoseAlgorithmIdentifiers.AesCcm16Tag128Key128 },
            { CoseVectors.CoseWgAesCcm03, CoseAlgorithmIdentifiers.AesCcm64Tag64Key128 },
            { CoseVectors.CoseWgAesCcm04, CoseAlgorithmIdentifiers.AesCcm64Tag128Key128 },
            { CoseVectors.CoseWgAesCcm05, CoseAlgorithmIdentifiers.AesCcm16Tag64Key256 },
            { CoseVectors.CoseWgAesCcm06, CoseAlgorithmIdentifiers.AesCcm16Tag128Key256 },
            { CoseVectors.CoseWgAesCcm07, CoseAlgorithmIdentifiers.AesCcm64Tag64Key256 },
            { CoseVectors.CoseWgAesCcm08, CoseAlgorithmIdentifiers.AesCcm64Tag128Key256 },
        };

    /// <summary>
    /// Gets the ChaCha20/Poly1305 <c>COSE_Encrypt</c> example: the message and its algorithm.
    /// </summary>
    public static TheoryData<string, int> ChaChaEncryptExamples { get; } =
        new() { { CoseVectors.CoseWgChaChaPoly01, CoseAlgorithmIdentifiers.ChaCha20Poly1305 } };

    /// <summary>
    /// Creates a test host that also registers AES-CCM with a 64-bit tag and draws from <paramref name="random"/>.
    /// </summary>
    /// <param name="random">The random source, or <c>null</c> for the default one.</param>
    /// <returns>The test host.</returns>
    private static CoseTestHost CreateHost(QueueRandomSource? random = null) =>
        new(
            randomSource: random,
            extraAlgorithms:
            [
                CoseAlgorithms.AesCcm16Tag64Key128,
                CoseAlgorithms.AesCcm16Tag64Key256,
                CoseAlgorithms.AesCcm64Tag64Key128,
                CoseAlgorithms.AesCcm64Tag64Key256,
            ]
        );

    /// <summary>
    /// Gets the name of the example key of an algorithm: <c>AES-128</c> for a 128-bit key, else <c>AES-256</c>.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The name of the key, one of the constants of <see cref="SpecificationExampleKeys"/>.</returns>
    private static string KeyNameOf(int algorithm) =>
        algorithm
            is CoseAlgorithmIdentifiers.AesCcm16Tag64Key128
                or CoseAlgorithmIdentifiers.AesCcm16Tag128Key128
                or CoseAlgorithmIdentifiers.AesCcm64Tag64Key128
                or CoseAlgorithmIdentifiers.AesCcm64Tag128Key128
            ? SpecificationExampleKeys.Aes128
            : SpecificationExampleKeys.Aes256;

    /// <summary>
    /// Gets the example key of an algorithm, without a key identifier.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The key.</returns>
    private static SecretKey KeyOf(CoseTestHost host, int algorithm) =>
        SpecificationExampleKeys.Create(host, KeyNameOf(algorithm), null);

    /// <summary>
    /// Gets the key identifier the recipient of a <c>COSE_Encrypt</c> example names: <c>sec-256</c> for
    /// ChaCha20/Poly1305, else <c>our-secret</c>, which the AES-CCM examples name whatever the size of their key.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The key identifier.</returns>
    private static string KeyIdOf(int algorithm) =>
        algorithm == CoseAlgorithmIdentifiers.ChaCha20Poly1305 ? "sec-256" : "our-secret";

    /// <summary>
    /// Gets the published nonce of an AES-CCM example, by the length field of its algorithm.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The nonce, in hexadecimal.</returns>
    private static string IvOf(int algorithm) =>
        algorithm
            is CoseAlgorithmIdentifiers.AesCcm16Tag64Key128
                or CoseAlgorithmIdentifiers.AesCcm16Tag128Key128
                or CoseAlgorithmIdentifiers.AesCcm16Tag64Key256
                or CoseAlgorithmIdentifiers.AesCcm16Tag128Key256
            ? AesCcm16Iv
            : AesCcm64Iv;

    /// <summary>
    /// Decrypts a <c>COSE_Encrypt0</c> with a key, reading an untagged message as one.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The message, in hexadecimal.</param>
    /// <param name="key">The key.</param>
    /// <param name="algorithm">The one content encryption algorithm the decryption permits.</param>
    /// <returns>The decrypted message.</returns>
    private static CoseVerifiedMessage Decrypt(
        CoseTestHost host,
        string message,
        SecretKey key,
        int algorithm
    ) =>
        host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                Keys = [key],
                UntaggedMessageType = CoseMessageType.Encrypt0,
            }
        );

    /// <summary>
    /// Decrypts a <c>COSE_Encrypt</c> whose one recipient is direct with a key, reading an untagged message as one.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The message, in hexadecimal.</param>
    /// <param name="key">The recipient's key.</param>
    /// <param name="algorithm">The one content encryption algorithm the decryption permits.</param>
    /// <returns>The decrypted message.</returns>
    private static CoseVerifiedMessage DecryptEncrypt(
        CoseTestHost host,
        string message,
        SecretKey key,
        int algorithm
    ) =>
        host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.Direct],
                Keys = [key],
                UntaggedMessageType = CoseMessageType.Encrypt,
            }
        );

    private static void AssertDecrypts(CoseTestHost host, string message, int algorithm)
    {
        var key = KeyOf(host, algorithm);

        var decrypted = Decrypt(host, message, key, algorithm);

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    private static void AssertTamperedFails(CoseTestHost host, string message, int algorithm)
    {
        var key = KeyOf(host, algorithm);
        var lastByte = message[^2..] == "00" ? "01" : "00";
        var tampered = message[..^2] + lastByte;

        var exception = Assert.Throws<CoseException>(() => Decrypt(host, tampered, key, algorithm));

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    private static void AssertEncryptDecrypts(CoseTestHost host, string message, int algorithm)
    {
        var key = SpecificationExampleKeys.Create(host, KeyNameOf(algorithm), KeyIdOf(algorithm));

        var decrypted = DecryptEncrypt(host, message, key, algorithm);

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    private static void AssertEncryptWithKeyOfAnotherSizeFails(
        CoseTestHost host,
        string message,
        int algorithm
    )
    {
        var otherName =
            KeyNameOf(algorithm) == SpecificationExampleKeys.Aes128
                ? SpecificationExampleKeys.Aes256
                : SpecificationExampleKeys.Aes128;
        var key = SpecificationExampleKeys.Create(host, otherName, KeyIdOf(algorithm));

        var exception = Assert.Throws<CoseException>(() =>
            DecryptEncrypt(host, message, key, algorithm)
        );

        Assert.Equal(CoseFailureCodes.KeyNotFound, exception.FailureCode);
    }

    #region Decrypt Tests

    [AesCcmTheory]
    [MemberData(nameof(Examples))]
    public async Task Decrypt_PublishedAesCcmExample_ReturnsThePlaintext(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertDecrypts(host, message, algorithm);
    }

    [ChaCha20Poly1305Theory]
    [MemberData(nameof(ChaChaExamples))]
    public async Task Decrypt_PublishedChaCha20Poly1305Example_ReturnsThePlaintext(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertDecrypts(host, message, algorithm);
    }

    [AesCcmTheory]
    [MemberData(nameof(Examples))]
    public async Task Decrypt_AesCcmWhenTheTagIsTampered_FailsWithDecryptionFailed(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertTamperedFails(host, message, algorithm);
    }

    [ChaCha20Poly1305Theory]
    [MemberData(nameof(ChaChaExamples))]
    public async Task Decrypt_ChaCha20Poly1305WhenTheTagIsTampered_FailsWithDecryptionFailed(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertTamperedFails(host, message, algorithm);
    }

    [AesCcmTheory]
    [MemberData(nameof(EncryptExamples))]
    public async Task Decrypt_PublishedAesCcmEncryptExample_ReturnsThePlaintext(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertEncryptDecrypts(host, message, algorithm);
    }

    [ChaCha20Poly1305Theory]
    [MemberData(nameof(ChaChaEncryptExamples))]
    public async Task Decrypt_PublishedChaCha20Poly1305EncryptExample_ReturnsThePlaintext(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertEncryptDecrypts(host, message, algorithm);
    }

    [AesCcmTheory]
    [MemberData(nameof(EncryptExamples))]
    public async Task Decrypt_AesCcmEncryptWithAKeyOfAnotherSize_FailsWithKeyNotFound(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertEncryptWithKeyOfAnotherSizeFails(host, message, algorithm);
    }

    [ChaCha20Poly1305Theory]
    [MemberData(nameof(ChaChaEncryptExamples))]
    public async Task Decrypt_ChaCha20Poly1305EncryptWithAKeyOfAnotherSize_FailsWithKeyNotFound(
        string message,
        int algorithm
    )
    {
        await using var host = CreateHost();

        AssertEncryptWithKeyOfAnotherSizeFails(host, message, algorithm);
    }

    [AesCcmFact]
    public async Task Decrypt_Rfc9052C41_ReturnsThePlaintext()
    {
        await using var host = CreateHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, OurSecret2);

        var decrypted = Decrypt(
            host,
            CoseVectors.Rfc9052C41Encrypt0,
            key,
            CoseAlgorithmIdentifiers.AesCcm16Tag64Key128
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
    }

    #endregion

    #region EncodeEncrypt0 Tests

    [AesCcmTheory]
    [MemberData(nameof(Examples))]
    public async Task EncodeEncrypt0_PublishedAesCcmExample_ProducesThePublishedBytes(
        string message,
        int algorithm
    )
    {
        var random = new QueueRandomSource();
        random.Enqueue(IvOf(algorithm));
        await using var host = CreateHost(random);
        var credentials = SpecificationExampleCredentials.Create(
            host,
            KeyNameOf(algorithm),
            null,
            algorithm
        );

        var encoded = host.Serializer.EncodeEncrypt0(
            SpecificationExampleContent.Create(),
            credentials,
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    [ChaCha20Poly1305Theory]
    [InlineData(CoseVectors.CoseWgChaChaPolyEnc01, "5C3A9950BD2852F66E6C8D4F")]
    public async Task EncodeEncrypt0_PublishedChaCha20Poly1305Example_ProducesThePublishedBytes(
        string message,
        string iv
    )
    {
        var random = new QueueRandomSource();
        random.Enqueue(iv);
        await using var host = CreateHost(random);
        var credentials = SpecificationExampleCredentials.Create(
            host,
            SpecificationExampleKeys.Aes256,
            null,
            CoseAlgorithmIdentifiers.ChaCha20Poly1305
        );

        var encoded = host.Serializer.EncodeEncrypt0(
            SpecificationExampleContent.Create(),
            credentials,
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    [AesCcmFact]
    public async Task EncodeEncrypt0_Rfc9052C41_ProducesThePublishedBytes()
    {
        var random = new QueueRandomSource();
        random.Enqueue(Rfc9052C41Iv);
        await using var host = CreateHost(random);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, OurSecret2);

        var encoded = host.Serializer.EncodeEncrypt0(
            SpecificationExampleContent.Create(),
            new CoseCredentials(key, CoseAlgorithms.AesCcm16Tag64Key128),
            new CoseEncodingParameters()
        );

        Assert.Equal(
            CoseVectors.Rfc9052C41Encrypt0,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion

    #region EncodeEncrypt Tests

    [AesCcmTheory]
    [MemberData(nameof(EncryptExamples))]
    public async Task EncodeEncrypt_PublishedAesCcmExample_ProducesThePublishedBytes(
        string message,
        int algorithm
    )
    {
        var random = new QueueRandomSource();
        random.Enqueue(IvOf(algorithm));
        await using var host = CreateHost(random);
        var recipients = SpecificationExampleCredentials.CreateRecipients(
            host,
            KeyNameOf(algorithm),
            KeyIdOf(algorithm),
            algorithm,
            CoseAlgorithmIdentifiers.Direct
        );

        var encoded = host.Serializer.EncodeEncrypt(
            SpecificationExampleContent.Create(),
            recipients,
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    [ChaCha20Poly1305Theory]
    [InlineData(CoseVectors.CoseWgChaChaPoly01, "26682306D4FB28CA01B43B80")]
    public async Task EncodeEncrypt_PublishedChaCha20Poly1305Example_ProducesThePublishedBytes(
        string message,
        string iv
    )
    {
        var random = new QueueRandomSource();
        random.Enqueue(iv);
        await using var host = CreateHost(random);
        var recipients = SpecificationExampleCredentials.CreateRecipients(
            host,
            SpecificationExampleKeys.Aes256,
            KeyIdOf(CoseAlgorithmIdentifiers.ChaCha20Poly1305),
            CoseAlgorithmIdentifiers.ChaCha20Poly1305,
            CoseAlgorithmIdentifiers.Direct
        );

        var encoded = host.Serializer.EncodeEncrypt(
            SpecificationExampleContent.Create(),
            recipients,
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion
}
