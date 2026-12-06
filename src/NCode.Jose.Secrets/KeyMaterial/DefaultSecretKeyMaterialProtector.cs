// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;

namespace NCode.Jose.Secrets.KeyMaterial;

/// <summary>
/// Provides the default implementation of <see cref="ISecretKeyMaterialProtector"/>: AES-256-GCM under a random key
/// made once, when the instance is constructed, and held in a <see cref="Secret{T}"/>, a pinned buffer that never
/// prints the key and is zeroed when the instance is disposed. The key is never stored or exported, so material
/// protected by one instance is unreadable by any other, in this process or another. The protected form is the 12-byte
/// nonce, the ciphertext and the 16-byte tag, 28 bytes longer than the plaintext, and each protection draws a fresh
/// random nonce.
/// </summary>
// See ADR-1540 and ADR-1567.
internal sealed class DefaultSecretKeyMaterialProtector : ISecretKeyMaterialProtector, IDisposable
{
    /// <summary>
    /// The size of the AES-256 key, in bytes.
    /// </summary>
    private const int KeySizeBytes = 32;

    /// <summary>
    /// The size of the random nonce that begins each protected value, in bytes.
    /// </summary>
    private const int NonceSizeBytes = 12;

    /// <summary>
    /// The size of the authentication tag that ends each protected value, in bytes.
    /// </summary>
    private const int TagSizeBytes = 16;

    /// <summary>
    /// The number of bytes a protected value adds to its plaintext, the nonce and the tag together.
    /// </summary>
    private const int OverheadBytes = NonceSizeBytes + TagSizeBytes;

    /// <summary>
    /// The random AES-256 key of <see cref="KeySizeBytes"/> bytes.
    /// </summary>
    // Internal so the tests can show the key is held in a Secret<T> that the debugger shows redacted; see ADR-1572.
    internal Secret<byte> Key { get; }

    /// <summary>
    /// Indicates whether the instance has been disposed and its key zeroed.
    /// </summary>
    private bool IsDisposed { get; set; }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultSecretKeyMaterialProtector"/> class with a random key.
    /// </summary>
    public DefaultSecretKeyMaterialProtector()
    {
        using var lease = BufferFactory.RentRandom(
            KeySizeBytes,
            isSensitive: true,
            out Span<byte> key
        );
        Key = Secret.Create<byte>(key);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (IsDisposed)
            return;

        IsDisposed = true;
        Key.Dispose();
    }

    /// <inheritdoc />
    public int GetProtectedLength(int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);

        return checked(plaintextLength + OverheadBytes);
    }

    /// <inheritdoc />
    public int Protect(ReadOnlySpan<byte> plaintext, Span<byte> destination)
    {
        var protectedLength = GetProtectedLength(plaintext.Length);
        if (destination.Length < protectedLength)
            throw new ArgumentException(
                "The destination is shorter than the protected length.",
                nameof(destination)
            );

        var nonce = destination[..NonceSizeBytes];
        var ciphertext = destination.Slice(NonceSizeBytes, plaintext.Length);
        var tag = destination.Slice(NonceSizeBytes + plaintext.Length, TagSizeBytes);

        RandomNumberGenerator.Fill(nonce);

        using var aesGcm = CreateAesGcm();
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);

        return protectedLength;
    }

    /// <inheritdoc />
    public int GetPlaintextLength(int protectedLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(protectedLength);

        if (protectedLength < OverheadBytes)
            throw new CryptographicException("The protected key material is malformed.");

        return protectedLength - OverheadBytes;
    }

    /// <inheritdoc />
    public int Unprotect(ReadOnlySpan<byte> protectedData, Span<byte> destination)
    {
        if (protectedData.Length < OverheadBytes)
            throw new CryptographicException("The protected key material is malformed.");

        var plaintextLength = protectedData.Length - OverheadBytes;
        if (destination.Length < plaintextLength)
            throw new ArgumentException(
                "The destination is shorter than the plaintext length.",
                nameof(destination)
            );

        var nonce = protectedData[..NonceSizeBytes];
        var ciphertext = protectedData.Slice(NonceSizeBytes, plaintextLength);
        var tag = protectedData.Slice(NonceSizeBytes + plaintextLength, TagSizeBytes);
        var plaintext = destination[..plaintextLength];

        using var aesGcm = CreateAesGcm();
        aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);

        return plaintextLength;
    }

    /// <summary>
    /// Creates an <see cref="AesGcm"/> over the key with a tag of <see cref="TagSizeBytes"/> bytes, throwing when the
    /// instance is disposed.
    /// </summary>
    private AesGcm CreateAesGcm()
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        var key = Key.Reveal();
        return new AesGcm(key, TagSizeBytes);
    }
}
