// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;

namespace NCode.Jose.Algorithms.Signature;

/// <summary>
/// Provides an implementation of <see cref="SignatureAlgorithm"/> that uses an <c>RSA</c> cryptographic algorithm for
/// digital signatures.
/// </summary>
/// <param name="name">Contains a <see cref="string"/> value that uniquely identifies the cryptographic
/// algorithm.</param>
/// <param name="hashAlgorithmName">Contains a <see cref="HashAlgorithmName"/> value that specifies the type of hash
/// function that is used by this digital signature algorithm.</param>
/// <param name="padding">Contains a <see cref="RSASignaturePadding"/> value that specifies the type of <c>RSA</c>
/// padding to use.</param>
internal class RsaSignatureAlgorithm(
    string name,
    HashAlgorithmName hashAlgorithmName,
    RSASignaturePadding padding
) : SignatureAlgorithm
{
    /*
        Digital Signature with RSASSA-PKCS1-v1_5
        Digital Signature with RSASSA-PSS
        A key of size 2048 bits or larger MUST be used with these algorithms.
    */
    private static IReadOnlyCollection<KeySizes> StaticKeyBitSizes { get; } =
    [new(minSize: 2048, maxSize: 16384, skipSize: 64)];

    private static IReadOnlyList<AlgorithmKeyType> StaticKeyTypes { get; } =
    [new(typeof(RsaSecretKey), StaticKeyBitSizes)];

    /// <inheritdoc />
    public override string Name { get; } = name;

    /// <inheritdoc />
    public override IReadOnlyList<AlgorithmKeyType> KeyTypes => StaticKeyTypes;

    /// <inheritdoc />
    public override HashAlgorithmName HashAlgorithmName { get; } = hashAlgorithmName;

    private RSASignaturePadding Padding { get; } = padding;

    /// <inheritdoc />
    public override int GetSignatureSizeBytes(int keySizeBits) => (keySizeBits + 7) >> 3;

    /// <inheritdoc />
    public override bool TrySign(
        SecretKey secretKey,
        ReadOnlySpan<byte> inputData,
        Span<byte> signature,
        out int bytesWritten
    )
    {
        var validatedSecurityKey = secretKey.Validate<RsaSecretKey>(StaticKeyBitSizes);

        using var key = validatedSecurityKey.ExportRSA();

        return key.TrySignData(inputData, signature, HashAlgorithmName, Padding, out bytesWritten);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies the signature itself, so a key that holds only its public half verifies with an
    /// <see cref="RSA"/> it keeps across verifications instead of importing its public key for each one.
    /// </remarks>
    // See ADR-1702 decision 1 in NCodeGroup/Secrets.
    public override bool Verify(
        SecretKey secretKey,
        ReadOnlySpan<byte> inputData,
        ReadOnlySpan<byte> signature
    )
    {
        var validatedSecurityKey = secretKey.Validate<RsaSecretKey>(StaticKeyBitSizes);

        return validatedSecurityKey.VerifyData(inputData, signature, HashAlgorithmName, Padding);
    }
}
