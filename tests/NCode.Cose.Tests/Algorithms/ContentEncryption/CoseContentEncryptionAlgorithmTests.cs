// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Cose.Algorithms.ContentEncryption;
using NCode.Jose;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Tests.Algorithms.ContentEncryption;

public class CoseContentEncryptionAlgorithmTests
{
    private static AuthenticatedEncryptionAlgorithm Get(string name)
    {
        Assert.True(CoseContentEncryptionAlgorithm.TryGet(name, out var algorithm));
        return algorithm;
    }

    private static byte[] Encrypt(
        AuthenticatedEncryptionAlgorithm algorithm,
        int key,
        int nonce,
        byte[] plainText,
        byte[] tag
    )
    {
        var cipherText = new byte[plainText.Length];
        algorithm.Encrypt(new byte[key], new byte[nonce], plainText, [1], cipherText, tag);
        return cipherText;
    }

    private static bool Decrypt(
        AuthenticatedEncryptionAlgorithm algorithm,
        byte[] cipherText,
        byte[] tag,
        byte[] plainText
    ) =>
        algorithm.TryDecrypt(
            new byte[algorithm.ContentKeySizeBytes],
            new byte[algorithm.NonceSizeBytes],
            cipherText,
            [1],
            tag,
            plainText,
            out _
        );

    private static void AssertRoundTrips(string name, int key, int nonce, int tag)
    {
        var algorithm = Get(name);
        var authenticationTag = new byte[tag];
        var cipherText = Encrypt(algorithm, key, nonce, [4, 5, 6], authenticationTag);
        var plainText = new byte[3];

        var decrypted = Decrypt(algorithm, cipherText, authenticationTag, plainText);

        Assert.True(decrypted);
        Assert.Equal([4, 5, 6], plainText);
    }

    private static void AssertTamperedTagThrows(string name, int key, int nonce, int tag)
    {
        var algorithm = Get(name);
        var authenticationTag = new byte[tag];
        var cipherText = Encrypt(algorithm, key, nonce, [4, 5, 6], authenticationTag);
        authenticationTag[0] ^= 1;

        var exception = Assert.Throws<JoseEncryptionException>(() =>
            Decrypt(algorithm, cipherText, authenticationTag, new byte[3])
        );

        Assert.IsType<CryptographicException>(exception.InnerException, exactMatch: false);
    }

    [AesCcmFact]
    public void TryDecrypt_WhenPlainTextHasAnotherSize_ReturnsFalse()
    {
        var algorithm = Get("AES-CCM-16-128-128");
        var authenticationTag = new byte[16];
        var cipherText = Encrypt(algorithm, 16, 13, [4, 5, 6], authenticationTag);

        var decrypted = Decrypt(algorithm, cipherText, authenticationTag, new byte[4]);

        Assert.False(decrypted);
    }

    #region TryGet Tests

    [Fact]
    public void TryGet_WhenGivenAJoseName_ReturnsFalse()
    {
        var found = CoseContentEncryptionAlgorithm.TryGet("A128GCM", out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion

    #region Encrypt Tests

    [AesCcmTheory]
    [InlineData("AES-CCM-16-64-128", 16, 13, 8)]
    [InlineData("AES-CCM-16-64-256", 32, 13, 8)]
    [InlineData("AES-CCM-64-64-128", 16, 7, 8)]
    [InlineData("AES-CCM-64-64-256", 32, 7, 8)]
    [InlineData("AES-CCM-16-128-128", 16, 13, 16)]
    [InlineData("AES-CCM-16-128-256", 32, 13, 16)]
    [InlineData("AES-CCM-64-128-128", 16, 7, 16)]
    [InlineData("AES-CCM-64-128-256", 32, 7, 16)]
    public void Encrypt_EachAesCcmName_RoundTrips(string name, int key, int nonce, int tag) =>
        AssertRoundTrips(name, key, nonce, tag);

    [ChaCha20Poly1305Fact]
    public void Encrypt_ChaCha20Poly1305_RoundTrips() =>
        AssertRoundTrips("ChaCha20/Poly1305", 32, 12, 16);

    [AesCcmTheory]
    [InlineData(32, 13, 16, 1, "cek")]
    [InlineData(16, 12, 16, 1, "nonce")]
    [InlineData(16, 13, 8, 1, "authenticationTag")]
    [InlineData(16, 13, 16, 65_536, "plainText")]
    public void Encrypt_SizeTheAlgorithmRefuses_ThrowsArgumentException(
        int key,
        int nonce,
        int tag,
        int length,
        string parameter
    )
    {
        var algorithm = Get("AES-CCM-16-128-128");

        var exception = Assert.Throws<ArgumentException>(() =>
            Encrypt(algorithm, key, nonce, new byte[length], new byte[tag])
        );

        Assert.Equal(parameter, exception.ParamName);
    }

    [AesCcmFact]
    public void Encrypt_WhenPlainTextHas65535BytesWithA13ByteNonce_ReturnsTheCipherText()
    {
        var algorithm = Get("AES-CCM-16-128-128");
        var plainText = new byte[65_535];

        var cipherText = Encrypt(algorithm, 16, 13, plainText, new byte[16]);

        Assert.Equal(plainText.Length, cipherText.Length);
    }

    #endregion

    #region TryDecrypt Tests

    [AesCcmTheory]
    [InlineData("AES-CCM-16-64-128", 16, 13, 8)]
    [InlineData("AES-CCM-64-128-256", 32, 7, 16)]
    public void TryDecrypt_AesCcmWhenTheTagIsTampered_ThrowsJoseEncryptionException(
        string name,
        int key,
        int nonce,
        int tag
    ) => AssertTamperedTagThrows(name, key, nonce, tag);

    [ChaCha20Poly1305Fact]
    public void TryDecrypt_ChaCha20Poly1305WhenTheTagIsTampered_ThrowsJoseEncryptionException() =>
        AssertTamperedTagThrows("ChaCha20/Poly1305", 32, 12, 16);

    [AesCcmTheory]
    [InlineData(32, 13, 16, "cek")]
    [InlineData(16, 12, 16, "nonce")]
    [InlineData(16, 13, 8, "authenticationTag")]
    public void TryDecrypt_SizeTheAlgorithmRefuses_ThrowsArgumentException(
        int key,
        int nonce,
        int tag,
        string parameter
    )
    {
        var algorithm = Get("AES-CCM-16-128-128");

        var exception = Assert.Throws<ArgumentException>(() =>
            algorithm.TryDecrypt(
                new byte[key],
                new byte[nonce],
                new byte[3],
                [1],
                new byte[tag],
                new byte[3],
                out _
            )
        );

        Assert.Equal(parameter, exception.ParamName);
    }

    #endregion
}
