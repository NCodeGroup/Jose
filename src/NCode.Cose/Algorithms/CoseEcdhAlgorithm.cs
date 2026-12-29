// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Implements ECDH-ES with HKDF (RFC 9053 §6.3.1), a COSE key distribution algorithm with no JOSE counterpart: an
/// ephemeral key agrees a shared secret with the recipient's key through the registered ECDH key agreements, and HKDF
/// derives the content key from it over the <c>COSE_KDF_Context</c>. It runs only through a COSE recipient, so the JOSE
/// key management members throw.
/// </summary>
// See ADR-1735.
internal sealed class CoseEcdhAlgorithm(
    string name,
    HashAlgorithmName hashAlgorithmName,
    IReadOnlyCollection<IEcdhKeyAgreement> keyAgreements
) : KeyManagementAlgorithm
{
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

    /// <inheritdoc />
    public override bool SupportsKeyWrapping => false;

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

    /// <inheritdoc />
    public override IReadOnlyCollection<KeySizes> GetLegalCekByteSizes(int kekSizeBits) =>
        [new(minSize: 1, maxSize: 64, skipSize: 1)];

    /// <inheritdoc />
    public override int GetEncryptedContentKeySizeBytes(int kekSizeBits, int cekSizeBytes) => 0;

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
    /// Creates the exception a JOSE key management member throws.
    /// </summary>
    /// <returns>The exception.</returns>
    private JoseException NotJose() =>
        new($"The '{Name}' algorithm runs only through a COSE recipient.");
}
