// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests;

/// <summary>
/// A key agreement over the NIST curves that agrees with the one ephemeral private key it was given instead of a new
/// one, so that a test reproduces a published ECDH-ES vector; every other member is the library's own.
/// </summary>
/// <param name="inner">The library's key agreement over the NIST curves.</param>
/// <param name="ephemeralKey">The curve and the private scalar of the ephemeral key.</param>
internal sealed class FixedEphemeralEcdhKeyAgreement(
    IEcdhKeyAgreement inner,
    ECParameters ephemeralKey
) : IEcdhKeyAgreement
{
    /// <summary>
    /// Gets the library's key agreement over the NIST curves.
    /// </summary>
    private IEcdhKeyAgreement Inner { get; } = inner;

    /// <summary>
    /// Gets the curve and the private scalar of the ephemeral key.
    /// </summary>
    private ECParameters EphemeralKey { get; } = ephemeralKey;

    /// <inheritdoc />
    public AlgorithmKeyType AlgorithmKeyType => Inner.AlgorithmKeyType;

    /// <inheritdoc />
    public int GetSharedSecretSizeBytes(SecretKey secretKey) =>
        Inner.GetSharedSecretSizeBytes(secretKey);

    /// <inheritdoc />
    public void AgreeWithEphemeralKey(
        SecretKey recipientKey,
        IBufferWriter<byte> ephemeralPublicKeyWriter,
        Span<byte> sharedSecret
    )
    {
        var eccSecretKey = Assert.IsAssignableFrom<EccSecretKey>(recipientKey);
        using var recipient = eccSecretKey.ExportECDiffieHellman();
        using var recipientPublicKey = recipient.PublicKey;
        using var ephemeral = ECDiffieHellman.Create(EphemeralKey);

        var rawSecret = ephemeral.DeriveRawSecretAgreement(recipientPublicKey);
        Assert.Equal(sharedSecret.Length, rawSecret.Length);
        rawSecret.CopyTo(sharedSecret);

        ephemeralPublicKeyWriter.Write(ephemeral.ExportSubjectPublicKeyInfo());
    }

    /// <inheritdoc />
    public void Agree(
        SecretKey recipientKey,
        SecretKey ephemeralPublicKey,
        Span<byte> sharedSecret
    ) => Inner.Agree(recipientKey, ephemeralPublicKey, sharedSecret);
}
