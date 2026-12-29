// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Cose.Messages;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Implements ECDH with HKDF (RFC 9053 §6.3.1 and §6.4.1), a COSE key distribution algorithm with no JOSE counterpart:
/// a key agrees a shared secret with the recipient's key through the registered ECDH key agreements, and HKDF derives a
/// key from it over the <c>COSE_KDF_Context</c>, which is the content key, or, with a key wrap, the key-encryption key
/// that wraps the content key with AES key wrap. It runs only through a COSE recipient, so the JOSE key management
/// members throw.
/// </summary>
/// <param name="name">The name of the algorithm.</param>
/// <param name="hashAlgorithmName">The hash algorithm of HKDF.</param>
/// <param name="keyAgreements">The registered ECDH key agreements.</param>
/// <param name="keyWrap">The AES key wrap that encrypts the content key under the derived key, or <c>null</c> when the
/// derived key is the content key.</param>
/// <param name="keyWrapAlgorithm">The JOSE algorithm that <paramref name="keyWrap"/> names, or <c>null</c> without a key
/// wrap.</param>
/// <param name="isStatic">Whether the sender agrees with a static key of its own (ECDH-SS) instead of an ephemeral one
/// (ECDH-ES).</param>
// See ADR-1735, ADR-1736 and ADR-1742.
internal sealed class CoseEcdhAlgorithm(
    string name,
    HashAlgorithmName hashAlgorithmName,
    IReadOnlyCollection<IEcdhKeyAgreement> keyAgreements,
    CoseEcdhKeyWrap? keyWrap = null,
    KeyManagementAlgorithm? keyWrapAlgorithm = null,
    bool isStatic = false
) : KeyManagementAlgorithm
{
    /// <summary>
    /// Gets whether the sender agrees with a static key of its own (ECDH-SS) instead of an ephemeral one (ECDH-ES).
    /// </summary>
    public bool IsStatic { get; } = isStatic;

    /// <summary>
    /// Gets the registered ECDH key agreements.
    /// </summary>
    private IReadOnlyCollection<IEcdhKeyAgreement> KeyAgreements { get; } = [.. keyAgreements];

    /// <inheritdoc />
    public override string Name { get; } = name;

    /// <summary>
    /// Gets the hash algorithm of HKDF.
    /// </summary>
    public HashAlgorithmName HashAlgorithmName { get; } = hashAlgorithmName;

    /// <inheritdoc />
    public override IReadOnlyList<AlgorithmKeyType> KeyTypes { get; } =
    [.. keyAgreements.Select(keyAgreement => keyAgreement.AlgorithmKeyType)];

    /// <summary>
    /// Gets the AES key wrap that encrypts the content key under the derived key, or <c>null</c> when the derived key is
    /// the content key.
    /// </summary>
    public CoseEcdhKeyWrap? KeyWrap { get; } =
        keyWrap is null == keyWrapAlgorithm is null
            ? keyWrap
            : throw new ArgumentException(
                "The key wrap and its JOSE algorithm are given together or not at all.",
                nameof(keyWrapAlgorithm)
            );

    /// <summary>
    /// Gets the JOSE algorithm that wraps the content key, or <c>null</c> without a key wrap.
    /// </summary>
    private KeyManagementAlgorithm? KeyWrapAlgorithm { get; } = keyWrapAlgorithm;

    /// <inheritdoc />
    public override bool SupportsKeyWrapping => KeyWrap is not null && KeyWrapAlgorithm is not null;

    /// <inheritdoc />
    public override bool IsKeyCompatible(SecretKey secretKey) =>
        TryGetKeyAgreement(secretKey, out _);

    /// <summary>
    /// Finds the one key agreement that accepts a key.
    /// </summary>
    /// <param name="secretKey">The key.</param>
    /// <param name="keyAgreement">The key agreement, when exactly one accepts the key.</param>
    /// <returns><c>true</c> when exactly one key agreement accepts the key.</returns>
    public bool TryGetKeyAgreement(
        SecretKey secretKey,
        [NotNullWhen(true)] out IEcdhKeyAgreement? keyAgreement
    )
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        keyAgreement = null;
        foreach (var candidate in KeyAgreements)
        {
            if (!candidate.AlgorithmKeyType.IsKeyCompatible(secretKey))
                continue;

            if (keyAgreement is not null)
            {
                keyAgreement = null;
                return false;
            }

            keyAgreement = candidate;
        }

        return keyAgreement is not null;
    }

    /// <summary>
    /// Derives a key from a shared secret with HKDF (RFC 5869) over the <c>COSE_KDF_Context</c>.
    /// </summary>
    /// <param name="sharedSecret">The shared secret, the input keying material.</param>
    /// <param name="salt">The salt, or no bytes when the recipient carries none.</param>
    /// <param name="context">The encoded <c>COSE_KDF_Context</c>, the info.</param>
    /// <param name="destination">The destination for the derived key, whose length is the key's size.</param>
    public void DeriveKey(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    ) => HKDF.DeriveKey(HashAlgorithmName, sharedSecret, destination, salt, context);

    /// <summary>
    /// Wraps a content key with AES key wrap under the key-encryption key that HKDF derived.
    /// </summary>
    /// <param name="keyFactory">The factory that holds the key-encryption key as a symmetric key.</param>
    /// <param name="keyEncryptionKey">The key-encryption key, as <see cref="DeriveKey"/> derived it.</param>
    /// <param name="contentKey">The content key.</param>
    /// <param name="encryptedContentKeyWriter">The destination for the wrapped content key.</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyFactory"/> or
    /// <paramref name="encryptedContentKeyWriter"/> is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">The algorithm has no key wrap, so its derived key is the content
    /// key.</exception>
    public void WrapContentKey(
        ISecretKeyFactory keyFactory,
        ReadOnlySpan<byte> keyEncryptionKey,
        ReadOnlySpan<byte> contentKey,
        IBufferWriter<byte> encryptedContentKeyWriter
    )
    {
        ArgumentNullException.ThrowIfNull(keyFactory);
        ArgumentNullException.ThrowIfNull(encryptedContentKeyWriter);
        var keyWrapAlgorithm = GetKeyWrapAlgorithm();
        var keyMetadata = new KeyMetadata();
        // SymmetricSecretKey is not disposable: it keeps the key-encryption key encrypted in memory.
        var key = keyFactory.CreateSymmetric(keyMetadata, keyEncryptionKey);
        var header = new Dictionary<string, object>();
        keyWrapAlgorithm.WrapKey(key, header, contentKey, encryptedContentKeyWriter);
    }

    /// <summary>
    /// Unwraps a content key with AES key wrap under the key-encryption key that HKDF derived.
    /// </summary>
    /// <param name="keyFactory">The factory that holds the key-encryption key as a symmetric key.</param>
    /// <param name="keyEncryptionKey">The key-encryption key, as <see cref="DeriveKey"/> derived it.</param>
    /// <param name="encryptedContentKey">The wrapped content key.</param>
    /// <param name="contentKey">The destination for the content key.</param>
    /// <param name="bytesWritten">The size of the content key.</param>
    /// <returns><c>true</c> when the content key was unwrapped, or <c>false</c> when the destination is too small.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="keyFactory"/> is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">The algorithm has no key wrap, so its derived key is the content
    /// key.</exception>
    /// <exception cref="JoseException">The wrapped content key is malformed, or its integrity check fails under the
    /// key-encryption key.</exception>
    public bool TryUnwrapContentKey(
        ISecretKeyFactory keyFactory,
        ReadOnlySpan<byte> keyEncryptionKey,
        ReadOnlySpan<byte> encryptedContentKey,
        Span<byte> contentKey,
        out int bytesWritten
    )
    {
        ArgumentNullException.ThrowIfNull(keyFactory);
        var keyWrapAlgorithm = GetKeyWrapAlgorithm();
        var keyMetadata = new KeyMetadata();
        // SymmetricSecretKey is not disposable: it keeps the key-encryption key encrypted in memory.
        var key = keyFactory.CreateSymmetric(keyMetadata, keyEncryptionKey);
        return keyWrapAlgorithm.TryUnwrapKey(
            key,
            CoseContentKeys.EmptyJoseHeader,
            encryptedContentKey,
            contentKey,
            out bytesWritten
        );
    }

    /// <inheritdoc />
    public override IReadOnlyCollection<KeySizes> GetLegalCekByteSizes(int kekSizeBits) =>
        KeyWrapAlgorithm is { } keyWrapAlgorithm
            ? keyWrapAlgorithm.GetLegalCekByteSizes(kekSizeBits)
            : [new(minSize: 1, maxSize: 64, skipSize: 1)];

    /// <inheritdoc />
    public override int GetEncryptedContentKeySizeBytes(int kekSizeBits, int cekSizeBytes) =>
        KeyWrapAlgorithm is { } keyWrapAlgorithm
            ? keyWrapAlgorithm.GetEncryptedContentKeySizeBytes(kekSizeBits, cekSizeBytes)
            : 0;

    /// <inheritdoc />
    public override void NewKey(
        SecretKey secretKey,
        IDictionary<string, object> header,
        Span<byte> contentKey
    ) => throw NotJose();

    /// <inheritdoc />
    public override void WrapKey(
        SecretKey secretKey,
        IDictionary<string, object> header,
        ReadOnlySpan<byte> contentKey,
        IBufferWriter<byte> encryptedContentKeyWriter
    ) => throw NotJose();

    /// <inheritdoc />
    public override void WrapNewKey(
        SecretKey secretKey,
        IDictionary<string, object> header,
        Span<byte> contentKey,
        IBufferWriter<byte> encryptedContentKeyWriter
    ) => throw NotJose();

    /// <inheritdoc />
    public override bool TryUnwrapKey(
        SecretKey secretKey,
        JsonElement header,
        ReadOnlySpan<byte> encryptedContentKey,
        Span<byte> contentKey,
        out int bytesWritten
    ) => throw NotJose();

    /// <summary>
    /// Gets the JOSE algorithm that wraps the content key, which an algorithm without a key wrap does not have.
    /// </summary>
    /// <returns>The key wrap algorithm.</returns>
    /// <exception cref="InvalidOperationException">The algorithm has no key wrap.</exception>
    private KeyManagementAlgorithm GetKeyWrapAlgorithm() =>
        KeyWrap is not null && KeyWrapAlgorithm is { } keyWrapAlgorithm
            ? keyWrapAlgorithm
            : throw new InvalidOperationException(
                $"The '{Name}' algorithm derives the content key itself and wraps no key."
            );

    /// <summary>
    /// Creates the exception a JOSE key management member throws.
    /// </summary>
    /// <returns>The exception.</returns>
    private JoseException NotJose() =>
        new($"The '{Name}' algorithm runs only through a COSE recipient.");
}
