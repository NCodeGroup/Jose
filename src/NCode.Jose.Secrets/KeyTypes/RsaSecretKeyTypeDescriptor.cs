// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.RemoteKeys;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for <see cref="SecretKeyTypes.Rsa"/> keys. RSA keys are
/// asymmetric and therefore expose exportable and importable public-key material.
/// </summary>
internal sealed class RsaSecretKeyTypeDescriptor(ISecretKeyFactory secretKeyFactory)
    : AsymmetricSecretKeyTypeDescriptor(secretKeyFactory),
        IRemoteSecretKeyTypeDescriptor
{
    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Rsa;

    /// <inheritdoc />
    public override Type KeyClrType => typeof(RsaSecretKey);

    /// <inheritdoc />
    public override JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Rsa;

    /// <inheritdoc />
    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        RejectCurveIfPresent(parameters) ?? ValidateKeySizeBits(parameters.KeySizeBits);

    private static string? ValidateKeySizeBits(int keySizeBits) =>
        keySizeBits < 2048 || keySizeBits > 16384 || keySizeBits % 8 != 0
            ? $"The RSA key size '{keySizeBits}' bits is invalid; expected a multiple of 8 "
                + "between 2048 and 16384 bits."
            : null;

    /// <inheritdoc />
    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
    {
        using var rsa = RSA.Create(parameters.KeySizeBits);
        return ExportPkcs8(rsa, ref keyMaterial);
    }

    /// <inheritdoc />
    protected override (byte[] SubjectPublicKeyInfo, int KeySizeBits) ImportPublicKeyPem(string pem)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            return (rsa.ExportSubjectPublicKeyInfo(), rsa.KeySize);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException(
                "The supplied public key PEM is not a valid RSA key.",
                exception
            );
        }
    }

    /// <inheritdoc />
    protected override bool TryGetCertificateKeySizeBits(
        X509Certificate2 certificate,
        out int keySizeBits
    )
    {
        using var rsa = certificate.GetRSAPublicKey();
        keySizeBits = rsa?.KeySize ?? 0;
        return rsa is not null;
    }

    /// <inheritdoc />
    protected override SecretKey CreatePrivateKeyFromPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> pkcs8
    ) => SecretKeyFactory.CreateRsaPkcs8(metadata, pkcs8);

    /// <inheritdoc />
    protected override SecretKey CreatePublicKeyFromSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo
    ) => SecretKeyFactory.CreateRsaSpki(metadata, subjectPublicKeyInfo);

    /// <inheritdoc />
    public SecretKey CreateRemoteKey(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    ) => SecretKeyFactory.CreateRsaRemote(metadata, subjectPublicKeyInfo, binding);
}
