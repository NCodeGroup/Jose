// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves AES-CCM and ChaCha20/Poly1305 (RFC 9053 §4.2 and §4.3) against the <c>COSE_Encrypt0</c> examples of the
/// cose-wg Examples repository: each decrypts as published, and a tampered tag fails with <c>decryption_failed</c>.
/// The tests register AES-CCM with a 64-bit tag, which <c>AddCoseLibrary()</c> leaves to the application (ADR-1734).
/// </summary>
public sealed class AeadSpecificationExampleTests
{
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
    /// Creates a test host that also registers AES-CCM with a 64-bit tag.
    /// </summary>
    /// <returns>The test host.</returns>
    private static CoseTestHost CreateHost() =>
        new(
            extraAlgorithms:
            [
                CoseAlgorithms.AesCcm16Tag64Key128,
                CoseAlgorithms.AesCcm16Tag64Key256,
                CoseAlgorithms.AesCcm64Tag64Key128,
                CoseAlgorithms.AesCcm64Tag64Key256,
            ]
        );

    /// <summary>
    /// Gets the example key of an algorithm: <c>AES-128</c> for a 128-bit key, else <c>AES-256</c>.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The key.</returns>
    private static SecretKey KeyOf(CoseTestHost host, int algorithm) =>
        SpecificationExampleKeys.Create(
            host,
            algorithm
                is CoseAlgorithmIdentifiers.AesCcm16Tag64Key128
                    or CoseAlgorithmIdentifiers.AesCcm16Tag128Key128
                    or CoseAlgorithmIdentifiers.AesCcm64Tag64Key128
                    or CoseAlgorithmIdentifiers.AesCcm64Tag128Key128
                ? SpecificationExampleKeys.Aes128
                : SpecificationExampleKeys.Aes256,
            null
        );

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

    #endregion
}
