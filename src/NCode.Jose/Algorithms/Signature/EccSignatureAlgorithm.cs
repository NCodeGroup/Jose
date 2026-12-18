// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Algorithms.Signature;

/// <summary>
/// Provides an implementation of <see cref="SignatureAlgorithm"/> that uses an <c>Elliptic-Curve (ECC)</c>
/// cryptographic algorithm for digital signatures, bound to the one curve its
/// <see cref="EccSignatureAlgorithmSpecification"/> names.
/// </summary>
// See ADR-1392.
internal class EccSignatureAlgorithm : SignatureAlgorithm
{
    /// <summary>
    /// Gets the value that each key in <see cref="CheckedKeys"/> maps to.
    /// </summary>
    private static object CheckedMarker { get; } = new();

    /// <inheritdoc />
    public override string Name { get; }

    /// <inheritdoc />
    public override IReadOnlyList<AlgorithmKeyType> KeyTypes { get; }

    private IReadOnlyList<KeySizes> KeyBitSizes => KeyTypes[0].KeyBitSizes;

    /// <inheritdoc />
    public override HashAlgorithmName HashAlgorithmName { get; }

    private int SignatureSizeBytes { get; }

    private ECCurve Curve { get; }

    /// <summary>
    /// Gets the keys whose curve has been checked, held weakly so that a key its caller drops is collected.
    /// </summary>
    private ConditionalWeakTable<EccSecretKey, object> CheckedKeys { get; } = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="EccSignatureAlgorithm"/> class.
    /// </summary>
    /// <param name="specification">The algorithm's name, the only elliptic curve its keys may use, and the hash
    /// function it signs with.</param>
    public EccSignatureAlgorithm(EccSignatureAlgorithmSpecification specification)
    {
        ArgumentNullException.ThrowIfNull(specification);

        Name = specification.Name;
        Curve = specification.Curve.Curve;
        HashAlgorithmName = specification.HashAlgorithmName;

        var keySizeBits = specification.Curve.CurveSizeBits;

        // An ECDSA signature is the pair (R, S), each the size of the curve's order rounded up to whole bytes
        // (RFC 7518 §3.4).
        SignatureSizeBytes = 2 * ((keySizeBits + 7) / 8);

        var algorithmCurve = new AlgorithmCurve(specification.Curve.CurveName, keySizeBits);
        KeyTypes = [AlgorithmKeyType.OnCurves(typeof(EccSecretKey), [algorithmCurve])];
    }

    /// <inheritdoc />
    public override int GetSignatureSizeBytes(int keySizeBits) => SignatureSizeBytes;

    // ADR-1392 decision 4 checks a key's curve by the curve itself, which takes an export of the platform key's
    // parameters, so the check runs once per key instance.
    /// <summary>
    /// Checks the key's curve, by the curve itself rather than its name, on the first operation of each key instance:
    /// a key's material doesn't change, so a key that signs or verifies again isn't checked again.
    /// </summary>
    /// <param name="secretKey">The key the operation uses.</param>
    /// <param name="key">The platform object the operation exported from <paramref name="secretKey"/>.</param>
    /// <exception cref="ArgumentException">The key's curve is not the algorithm's curve.</exception>
    private void EnsureCurve(EccSecretKey secretKey, ECDsa key)
    {
        if (CheckedKeys.TryGetValue(secretKey, out _))
            return;

        var parameters = key.ExportParameters(includePrivateParameters: false);
        if (!EccCurveSpecification.IsSameNamedCurve(parameters.Curve, Curve))
        {
            throw new ArgumentException(
                "The secret key's elliptic curve is not valid for this cryptographic algorithm.",
                nameof(secretKey)
            );
        }

        CheckedKeys.AddOrUpdate(secretKey, CheckedMarker);
    }

    /// <inheritdoc />
    public override bool TrySign(
        SecretKey secretKey,
        ReadOnlySpan<byte> inputData,
        Span<byte> signature,
        out int bytesWritten
    )
    {
        var validatedSecurityKey = secretKey.Validate<EccSecretKey>(KeyBitSizes);

        using var key = validatedSecurityKey.ExportECDsa();
        EnsureCurve(validatedSecurityKey, key);

        return key.TrySignData(inputData, signature, HashAlgorithmName, out bytesWritten);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The first operation with a key instance, a signing or a verification, exports an <see cref="ECDsa"/> to check
    /// the key's curve and signs or verifies with it. Each later verification with that instance goes through the key
    /// itself, so a key that holds only its public half verifies with an <see cref="ECDsa"/> it keeps across
    /// verifications instead of importing its public key for each one.
    /// </remarks>
    // See ADR-1392 decision 4, and ADR-1702 decision 1 in NCodeGroup/Secrets. Verifying through the key when the
    // first operation with a key instance is a verification would import a key that verifies only once, such as a
    // DPoP proof's, twice.
    public override bool Verify(
        SecretKey secretKey,
        ReadOnlySpan<byte> inputData,
        ReadOnlySpan<byte> signature
    )
    {
        var validatedSecurityKey = secretKey.Validate<EccSecretKey>(KeyBitSizes);

        if (CheckedKeys.TryGetValue(validatedSecurityKey, out _))
            return validatedSecurityKey.VerifyData(inputData, signature, HashAlgorithmName);

        using var key = validatedSecurityKey.ExportECDsa();
        EnsureCurve(validatedSecurityKey, key);

        return key.VerifyData(inputData, signature, HashAlgorithmName);
    }
}
