// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using NCode.Buffers;

namespace NCode.Jose.Secrets.KeyMaterial;

// See ADR-1540.
public class DefaultSecretKeyMaterialProtectorTests
{
    private const int PlaintextLength = 48;
    private const int OverheadBytes = 28;

    private static byte[] CreatePlaintext() => RandomNumberGenerator.GetBytes(PlaintextLength);

    private static byte[] Protect(DefaultSecretKeyMaterialProtector protector, byte[] plaintext)
    {
        var protectedData = new byte[protector.GetProtectedLength(plaintext.Length)];
        var bytesWritten = protector.Protect(plaintext, protectedData);
        Assert.Equal(protectedData.Length, bytesWritten);
        return protectedData;
    }

    private static byte[] Unprotect(
        DefaultSecretKeyMaterialProtector protector,
        byte[] protectedData
    )
    {
        var plaintext = new byte[protector.GetPlaintextLength(protectedData.Length)];
        var bytesWritten = protector.Unprotect(protectedData, plaintext);
        Assert.Equal(plaintext.Length, bytesWritten);
        return plaintext;
    }

    // Every instance field of the protector except its disposed flag, which is where its key can be.
    private static FieldInfo[] KeyFields() =>
        [
            .. typeof(DefaultSecretKeyMaterialProtector)
                .GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .Where(static field => field.FieldType != typeof(bool)),
        ];

    // The one field that holds the key, which must be a Secret<byte>.
    private static Secret<byte> GetKey(DefaultSecretKeyMaterialProtector protector)
    {
        var fields = KeyFields();
        var field = Assert.Single(fields);
        var value = field.GetValue(protector);
        return Assert.IsType<Secret<byte>>(value);
    }

    #region Protect Tests

    [Fact]
    public void Protect_Always_IsTheNonceTheCiphertextAndTheTag()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();

        var protectedData = Protect(protector, plaintext);
        var plaintextIndex = protectedData.AsSpan().IndexOf(plaintext);

        Assert.Equal(plaintext.Length + OverheadBytes, protectedData.Length);
        Assert.Equal(-1, plaintextIndex);
    }

    [Fact]
    public void Protect_WhenCalledTwice_DrawsAFreshNonce()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();

        var first = Protect(protector, plaintext);
        var second = Protect(protector, plaintext);
        var firstNonce = first.AsSpan(0, 12).ToArray();
        var secondNonce = second.AsSpan(0, 12).ToArray();

        Assert.NotEqual(firstNonce, secondNonce);
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Protect_WhenTheDestinationIsShort_Throws()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();
        var destination = new byte[plaintext.Length + OverheadBytes - 1];

        var exception = Assert.Throws<ArgumentException>(() =>
            protector.Protect(plaintext, destination)
        );

        Assert.Equal("destination", exception.ParamName);
    }

    [Fact]
    public void Protect_WhenDisposed_Throws()
    {
        var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();
        var destination = new byte[plaintext.Length + OverheadBytes];
        protector.Dispose();

        Assert.Throws<ObjectDisposedException>(() => protector.Protect(plaintext, destination));
    }

    [Fact]
    public void Protect_WhenThePlaintextIsEmpty_RoundTrips()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        byte[] plaintext = [];

        var protectedData = Protect(protector, plaintext);
        var actual = Unprotect(protector, protectedData);

        Assert.Equal(OverheadBytes, protectedData.Length);
        Assert.Empty(actual);
    }

    #endregion

    #region GetProtectedLength Tests

    [Fact]
    public void GetProtectedLength_WhenNegative_Throws()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            protector.GetProtectedLength(-1)
        );

        Assert.Equal("plaintextLength", exception.ParamName);
    }

    #endregion

    #region GetPlaintextLength Tests

    [Fact]
    public void GetPlaintextLength_WhenShorterThanTheNonceAndTag_ThrowsCryptographicException()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();

        Assert.Throws<CryptographicException>(() =>
            protector.GetPlaintextLength(OverheadBytes - 1)
        );
    }

    [Fact]
    public void GetPlaintextLength_WhenNegative_Throws()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            protector.GetPlaintextLength(-1)
        );

        Assert.Equal("protectedLength", exception.ParamName);
    }

    #endregion

    #region Unprotect Tests

    [Fact]
    public void Unprotect_WhenProtectedByTheSameInstance_RoundTrips()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(protector, plaintext);

        var actual = Unprotect(protector, protectedData);

        Assert.Equal(plaintext, actual);
    }

    [Fact]
    public void Unprotect_WhenProtectedByAnotherInstance_Throws()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        using var other = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(other, plaintext);
        var destination = new byte[plaintext.Length];

        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    [Fact]
    public void Unprotect_WhenTheProtectedDataIsTampered_Throws()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(protector, plaintext);
        protectedData[20] ^= 0x01;
        var destination = new byte[plaintext.Length];

        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    [Fact]
    public void Unprotect_WhenTheProtectedDataIsShorterThanTheNonceAndTag_Throws()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var protectedData = new byte[OverheadBytes - 1];
        var destination = new byte[PlaintextLength];

        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    [Fact]
    public void Unprotect_WhenDisposed_Throws()
    {
        var protector = new DefaultSecretKeyMaterialProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(protector, plaintext);
        var destination = new byte[plaintext.Length];
        protector.Dispose();

        Assert.Throws<ObjectDisposedException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    #endregion

    #region Key Property Tests

    [Fact]
    public void Key_Always_IsHeldInASecretTheDebuggerShowsRedacted()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();

        var key = GetKey(protector);
        var text = key.ToString();
        var display = typeof(Secret<byte>).GetCustomAttribute<DebuggerDisplayAttribute>();

        Assert.Equal("[REDACTED]", text);
        Assert.Equal("[REDACTED]", display?.Value);
    }

    #endregion

    #region ToString Tests

    [Fact]
    public void ToString_Always_CarriesNoKey()
    {
        using var protector = new DefaultSecretKeyMaterialProtector();
        var key = GetKey(protector);
        var revealed = key.Reveal();
        var hex = BinaryTextEncoding.EncodeToString(revealed, BinaryTextFormat.HexUpper);
        var base64Url = BinaryTextEncoding.EncodeToString(
            revealed,
            BinaryTextFormat.Base64UrlStrict
        );

        var text = protector.ToString();

        Assert.DoesNotContain(hex, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(base64Url, text, StringComparison.Ordinal);
    }

    #endregion
}
