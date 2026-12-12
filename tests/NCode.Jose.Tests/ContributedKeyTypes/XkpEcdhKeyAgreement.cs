// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.ContributedKeyTypes;

/// <summary>
/// An ECDH agreement over the key material of the <c>XKP</c> key type the tests contribute, a P-256 key, so the
/// <c>ECDH-ES</c> algorithms accept <see cref="XkpSecretKey"/> keys.
/// </summary>
internal sealed class XkpEcdhKeyAgreement : IEcdhKeyAgreement
{
    /// <summary>
    /// Gets the key type this agreement serves: <see cref="XkpSecretKey"/> keys of 256 bits.
    /// </summary>
    public AlgorithmKeyType AlgorithmKeyType { get; } =
        new(typeof(XkpSecretKey), [new KeySizes(minSize: 256, maxSize: 256, skipSize: 0)]);

    /// <summary>
    /// Gets the size of a P-256 shared secret, 32 bytes, whatever the key.
    /// </summary>
    public int GetSharedSecretSizeBytes(SecretKey secretKey) => 32;

    /// <summary>
    /// Generates a P-256 ephemeral key, agrees on the shared secret with the recipient's public key, and writes the
    /// ephemeral public key as a <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    public void AgreeWithEphemeralKey(
        SecretKey recipientKey,
        IBufferWriter<byte> ephemeralPublicKeyWriter,
        Span<byte> sharedSecret
    )
    {
        using var recipient = ECDiffieHellman.Create();
        recipient.ImportSubjectPublicKeyInfo(
            ((XkpSecretKey)recipientKey).SubjectPublicKeyInfo,
            out _
        );
        using var recipientPublicKey = recipient.PublicKey;
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ephemeral.DeriveRawSecretAgreement(recipientPublicKey).CopyTo(sharedSecret);
        ephemeralPublicKeyWriter.Write(ephemeral.ExportSubjectPublicKeyInfo());
    }

    /// <summary>
    /// Agrees on the shared secret from the recipient's private key and the sender's ephemeral public key; throws
    /// when the recipient's key holds only its public half.
    /// </summary>
    public void Agree(SecretKey recipientKey, SecretKey ephemeralPublicKey, Span<byte> sharedSecret)
    {
        using var recipient = ECDiffieHellman.Create();
        recipient.ImportPkcs8PrivateKey(
            ((XkpSecretKey)recipientKey).Pkcs8PrivateKey
                ?? throw new InvalidOperationException("The key holds only its public half."),
            out _
        );
        using var ephemeral = ECDiffieHellman.Create();
        ephemeral.ImportSubjectPublicKeyInfo(
            ((XkpSecretKey)ephemeralPublicKey).SubjectPublicKeyInfo,
            out _
        );
        using var ephemeralPublic = ephemeral.PublicKey;
        recipient.DeriveRawSecretAgreement(ephemeralPublic).CopyTo(sharedSecret);
    }
}
