// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for <see cref="SecretKeyTypes.Symmetric"/> keys. Symmetric keys
/// have no public key, so <see cref="ISecretKeyTypeDescriptor.SupportsPublicKeyExport"/> is <c>false</c>; their
/// generated material is the one-time reveal value.
/// </summary>
// See [NCodeGroup/identity ADR-1050](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1050-a-secret-is-generated-by-the-server-revealed-once-and-never-cached.md).
internal sealed class SymmetricSecretKeyTypeDescriptor(ISecretKeyFactory secretKeyFactory)
    : SecretKeyTypeDescriptor
{
    private ISecretKeyFactory SecretKeyFactory { get; } = secretKeyFactory;

    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Symmetric;

    /// <inheritdoc />
    public override Type KeyClrType => typeof(SymmetricSecretKey);

    /// <inheritdoc />
    public override JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Oct;

    /// <inheritdoc />
    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        RejectCurveIfPresent(parameters) ?? ValidateKeySizeBits(parameters.KeySizeBits);

    private static string? ValidateKeySizeBits(int keySizeBits) =>
        keySizeBits < 128 || keySizeBits % 8 != 0
            ? $"The symmetric key size '{keySizeBits}' bits is invalid; expected a multiple of 8 "
                + "that is at least 128 bits."
            : null;

    /// <inheritdoc />
    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
    {
        var keySizeBits = parameters.KeySizeBits;
        if (keySizeBits <= 0 || keySizeBits % 8 != 0)
        {
            throw new ArgumentException(
                "The symmetric key size (in bits) must be a positive multiple of 8.",
                nameof(parameters)
            );
        }

        var keySizeBytes = keySizeBits >> 3;
        var span = keyMaterial.GetSpan(keySizeBytes);
        var key = span[..keySizeBytes];
        RandomNumberGenerator.Fill(key);

        // Reveal-once plaintext for symmetric shared secrets ([NCodeGroup/identity ADR-1050](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1050-a-secret-is-generated-by-the-server-revealed-once-and-never-cached.md)); asymmetric private keys stay null.
        // See ADR-1571.
        using var lease = BinaryTextEncoding.RentEncoded(
            key,
            BinaryTextFormat.Base64UrlStrict,
            isSensitive: true,
            out Span<char> text
        );
        var secretMaterial = Secret.Create<char>(text);
        keyMaterial.Advance(keySizeBytes);

        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = keySizeBits,
            SecretEncoding = SecretEncodings.SymmetricRaw,
            SecretMaterial = secretMaterial,
            PublicKey = null,
        };
    }

    /// <inheritdoc />
    public override SecretKey DeserializeKeyMaterial(
        KeyMetadata metadata,
        string secretEncoding,
        ReadOnlySpan<byte> keyMaterial
    )
    {
        if (secretEncoding != SecretEncodings.SymmetricRaw)
        {
            throw new InvalidOperationException(
                $"The '{secretEncoding}' encoding is not supported for a '{KeyType}' secret."
            );
        }

        return SecretKeyFactory.CreateSymmetric(metadata, keyMaterial);
    }
}
