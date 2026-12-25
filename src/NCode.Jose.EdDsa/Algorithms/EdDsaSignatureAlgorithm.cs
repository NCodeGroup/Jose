// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Secrets.Keys;

namespace NCode.Jose.EdDsa.Algorithms;

/// <summary>
/// The <c>EdDSA</c> (RFC 8037) <see cref="SignatureAlgorithm"/>, registered under three <c>JOSE</c> algorithm names:
/// the polymorphic <c>EdDSA</c>, which selects the concrete curve (Ed25519 or Ed448) from the key's
/// <see cref="OkpSecretKey.CurveName"/> at signing and verification time, and the fully-specified <c>Ed25519</c> and
/// <c>Ed448</c>, each of which accepts only keys on its own curve. An <c>OKP</c> key on a key-agreement curve (X25519,
/// X448) is never accepted, even though its key size matches an Ed25519 key's.
/// </summary>
/// <param name="name">The <c>JOSE</c> algorithm name.</param>
/// <param name="curve">The curve the algorithm is fixed to, or <see langword="null"/> to accept either curve.</param>
internal sealed class EdDsaSignatureAlgorithm(string name, EdwardsOkpCurve? curve)
    : SignatureAlgorithm
{
    /// <inheritdoc />
    public override string Name { get; } = name;

    /// <inheritdoc />
    public override IReadOnlyList<AlgorithmKeyType> KeyTypes { get; } =
    [
        AlgorithmKeyType.OnCurves(
            typeof(OkpSecretKey),
            [
                .. (
                    curve is not null
                        ? [curve]
                        : (EdwardsOkpCurve[])[OkpCurves.Ed25519, OkpCurves.Ed448]
                ).Select(signingCurve => new AlgorithmCurve(
                    signingCurve.Name,
                    signingCurve.KeySizeBits
                )),
            ]
        ),
    ];

    /// <summary>
    /// Looks up the implementation of a key's curve.
    /// </summary>
    /// <param name="key">The key, already checked by <c>GetCompatibleKey</c>.</param>
    /// <returns>The curve's implementation.</returns>
    /// <exception cref="InvalidOperationException">The curve has no implementation.</exception>
    // See ADR-1390 and ADR-1720: GetCompatibleKey has already checked the key's curve against KeyTypes, which name
    // only signing curves, so an X25519 or X448 key never gets here; this only looks up the curve's implementation.
    private EdwardsOkpCurve ResolveCurve(OkpSecretKey key) =>
        OkpCurves.TryGetByName(key.CurveName, out EdwardsOkpCurve? resolved)
            ? resolved
            : throw new InvalidOperationException(
                $"The OKP curve '{key.CurveName}' is not supported by the '{Name}' algorithm."
            );

    /// <inheritdoc />
    public override HashFunction GetTokenHashFunction(SecretKey secretKey, out int hashSizeBytes)
    {
        var okpSecretKey = GetCompatibleKey<OkpSecretKey>(secretKey);

        var resolved = ResolveCurve(okpSecretKey);

        return resolved.GetTokenHashFunction(out hashSizeBytes);
    }

    /// <summary>
    /// Gets the <see cref="HashAlgorithmName"/> used for derived hashes (for example OpenID Connect <c>at_hash</c> /
    /// <c>c_hash</c>). <c>EdDSA</c> hashes internally; SHA-512 is the conventional companion hash.
    /// </summary>
    public override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA512;

    /// <inheritdoc />
    public override int GetSignatureSizeBytes(int keySizeBits) =>
        OkpCurves.TryGetSigningCurveByKeySizeBits(keySizeBits, out var curve)
            ? curve.SignatureSize
            : throw new ArgumentOutOfRangeException(
                nameof(keySizeBits),
                keySizeBits,
                "The key size does not correspond to a supported OKP curve."
            );

    /// <inheritdoc />
    public override bool TrySign(
        SecretKey secretKey,
        ReadOnlySpan<byte> inputData,
        Span<byte> signature,
        out int bytesWritten
    )
    {
        var okpSecretKey = GetCompatibleKey<OkpSecretKey>(secretKey);

        var curve = ResolveCurve(okpSecretKey);

        if (!okpSecretKey.HasPrivateKey)
        {
            throw new InvalidOperationException(
                "The OKP secret key holds only the public half and cannot sign."
            );
        }

        if (signature.Length < curve.SignatureSize)
        {
            bytesWritten = 0;
            return false;
        }

        Span<byte> seed = stackalloc byte[curve.PrivateKeySize];
        using (seed.GetSecureLifetime())
        {
            var writer = new FixedSpanBufferWriter<byte>(seed);
            okpSecretKey.ExportPrivateKey(ref writer);
            curve.Sign(seed, inputData, signature[..curve.SignatureSize]);
        }

        bytesWritten = curve.SignatureSize;
        return true;
    }

    /// <inheritdoc />
    public override bool Verify(
        SecretKey secretKey,
        ReadOnlySpan<byte> inputData,
        ReadOnlySpan<byte> signature
    )
    {
        var okpSecretKey = GetCompatibleKey<OkpSecretKey>(secretKey);

        var curve = ResolveCurve(okpSecretKey);

        if (signature.Length != curve.SignatureSize)
        {
            return false;
        }

        Span<byte> publicKey = stackalloc byte[curve.PublicKeySize];
        var writer = new FixedSpanBufferWriter<byte>(publicKey);
        okpSecretKey.ExportPublicKey(ref writer);

        return curve.Verify(publicKey, inputData, signature);
    }
}
