// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Algorithms.KeyManagement;

/// <summary>
/// Provides the <see cref="IEcdhKeyAgreement"/> of the <c>ECDH-ES</c> algorithms over <c>EC</c> keys on the
/// <c>P-256</c>, <c>P-384</c> and <c>P-521</c> curves (RFC 7518 §4.6). The shared secret <c>Z</c> is the x-coordinate
/// of the agreed point, of the curve's field size (NIST SP 800-56A §5.7.1.2). An ephemeral public key is validated to
/// lie on the recipient's curve when it is imported, and the recipient's curve is checked again when the key is used.
/// </summary>
// See ADR-1389.
internal sealed class EccEcdhKeyAgreement : IEcdhKeyAgreement
{
    private const string NotOnRecipientCurve =
        "The ephemeral public key is not on the curve of the recipient's key.";

    // RFC 7518 §4.6 names ECDH-ES over the NIST curves, which the curve catalog also seeds (ADR-1068).
    private static EccCurveSpecification[] SupportedCurves { get; } =
    [EccCurveSpecification.P256, EccCurveSpecification.P384, EccCurveSpecification.P521];

    private static bool IsSupportedCurve(ECCurve curve)
    {
        foreach (var supported in SupportedCurves)
        {
            if (EccCurveSpecification.IsSameNamedCurve(curve, supported.Curve))
                return true;
        }

        return false;
    }

    private static void CopySharedSecret(byte[] secret, Span<byte> sharedSecret)
    {
        using (secret.AsSpan().GetSecureLifetime())
        {
            if (secret.Length != sharedSecret.Length)
            {
                throw new CryptographicException(
                    "The shared secret does not have the size of the curve's field."
                );
            }

            secret.CopyTo(sharedSecret);
        }
    }

    /// <inheritdoc />
    public AlgorithmKeyType AlgorithmKeyType { get; } =
        AlgorithmKeyType.OnCurves(
            typeof(EccSecretKey),
            [
                .. SupportedCurves.Select(curve => new AlgorithmCurve(
                    curve.CurveName,
                    curve.CurveSizeBits
                )),
            ]
        );

    /// <inheritdoc />
    public int GetSharedSecretSizeBytes(SecretKey secretKey) => secretKey.KeySizeBytes;

    /// <inheritdoc />
    public void AgreeWithEphemeralKey(
        SecretKey recipientKey,
        IBufferWriter<byte> ephemeralPublicKeyWriter,
        Span<byte> sharedSecret
    )
    {
        var eccSecretKey = Validate(recipientKey);

        using var recipient = eccSecretKey.ExportECDiffieHellman();
        using var recipientPublicKey = recipient.PublicKey;
        var curve = eccSecretKey.GetECCurve();
        using var ephemeral = ECDiffieHellman.Create(curve);

        var rawSecret = ephemeral.DeriveRawSecretAgreement(recipientPublicKey);
        CopySharedSecret(rawSecret, sharedSecret);

        // RFC 7518 §4.6.1.1: only the ephemeral public key leaves this method.
        var ephemeralPublicKey = ephemeral.ExportSubjectPublicKeyInfo();
        ephemeralPublicKeyWriter.Write(ephemeralPublicKey);
    }

    /// <inheritdoc />
    public void Agree(SecretKey recipientKey, SecretKey ephemeralPublicKey, Span<byte> sharedSecret)
    {
        var eccSecretKey = Validate(recipientKey);

        if (ephemeralPublicKey is not EccSecretKey ephemeralEccSecretKey)
        {
            throw new JoseException(NotOnRecipientCurve);
        }

        var ephemeralCurve = ephemeralEccSecretKey.GetECCurve();
        var recipientCurve = eccSecretKey.GetECCurve();
        if (!EccCurveSpecification.IsSameNamedCurve(ephemeralCurve, recipientCurve))
        {
            throw new JoseException(NotOnRecipientCurve);
        }

        using var recipient = eccSecretKey.ExportECDiffieHellman();
        using var ephemeral = ephemeralEccSecretKey.ExportECDiffieHellman();
        using var ephemeralPublic = ephemeral.PublicKey;

        var rawSecret = recipient.DeriveRawSecretAgreement(ephemeralPublic);
        CopySharedSecret(rawSecret, sharedSecret);
    }

    /// <summary>
    /// Checks that a key is an <see cref="EccSecretKey"/> that the key type accepts and that is on a supported curve.
    /// </summary>
    /// <param name="secretKey">The key to check.</param>
    /// <returns>The key as an <see cref="EccSecretKey"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKey"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">The key is not valid for the ECDH-ES algorithms; its parameter name is
    /// <c>recipientKey</c>.</exception>
    // See ADR-1720: a key agreement isn't a KeyedAlgorithm, so it checks the key through its AlgorithmKeyType, then by
    // the curve itself.
    private EccSecretKey Validate(SecretKey secretKey)
    {
        ArgumentNullException.ThrowIfNull(secretKey);

        if (
            secretKey is EccSecretKey eccSecretKey
            && AlgorithmKeyType.IsKeyCompatible(eccSecretKey)
        )
        {
            var curve = eccSecretKey.GetECCurve();
            if (IsSupportedCurve(curve))
                return eccSecretKey;
        }

        // the argument that is invalid is the caller's key, not this helper's parameter
#pragma warning disable CA2208
        throw new ArgumentException(
            "The secret key's elliptic curve is not valid for the ECDH-ES algorithms.",
            "recipientKey"
        );
#pragma warning restore CA2208
    }
}
