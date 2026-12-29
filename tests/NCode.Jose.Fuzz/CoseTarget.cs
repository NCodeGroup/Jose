// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>cose</c> target: a COSE message, inspected, verified, decrypted and its countersignatures verified
/// with the fuzz key, and a COSE_Key or COSE_KeySet, read as public keys and as a symmetric key.
/// </summary>
// See ADR-1692 decision 3: a COSE message or key that fails throws a CoseException.
internal static class CoseTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "cose";

    /// <summary>
    /// Gets the parameters that verify a message with the fuzz key.
    /// </summary>
    private static CoseVerificationParameters Verification { get; } =
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256, CoseAlgorithmIdentifiers.Es256],
            Keys = [FuzzServices.Key],
        };

    /// <summary>
    /// Gets the parameters that decrypt a message with the fuzz key.
    /// </summary>
    private static CoseDecryptionParameters Decryption { get; } =
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A256Gcm, CoseAlgorithmIdentifiers.A128Gcm],
            Keys = [FuzzServices.Key],
        };

    /// <summary>
    /// Gets the parameters that verify the countersignatures of a message with the fuzz key.
    /// </summary>
    private static CoseCountersignatureParameters Countersignatures { get; } =
        new() { ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256], Keys = [FuzzServices.Key] };

    /// <summary>
    /// Reads the input as a COSE message, as a public COSE_Key or COSE_KeySet, and as a symmetric COSE_Key.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        ReadOnlyMemory<byte> message = input.ToArray();
        var serializer = FuzzServices.Get<ICoseSerializer>();
        var keyConverter = FuzzServices.Get<ICoseKeyConverter>();
        FuzzServices.Attempt(Name, () => serializer.Inspect(message, null), IsDocumented);
        FuzzServices.Attempt(Name, () => serializer.Verify(message, Verification), IsDocumented);
        FuzzServices.Attempt(Name, () => serializer.Decrypt(message, Decryption), IsDocumented);
        FuzzServices.Attempt(
            Name,
            () => serializer.VerifyCountersignatures(message, Countersignatures),
            IsDocumented
        );
        FuzzServices.Attempt(Name, () => keyConverter.ReadPublicKey(message), IsDocumented);
        FuzzServices.Attempt(Name, () => keyConverter.ReadPublicKeySet(message), IsDocumented);
        FuzzServices.Attempt(Name, () => keyConverter.ReadSymmetricKey(message), IsDocumented);
    }

    /// <summary>
    /// Writes the seeds: every message and key of the COSE tests' published examples, a COSE_Mac0 and a COSE_Encrypt0
    /// of the fuzz key, and a COSE_Key and a COSE_KeySet of a P-256 public key.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when the seeds are written.</returns>
    public static async ValueTask WriteSeedsAsync(
        SeedWriter seeds,
        CancellationToken cancellationToken
    )
    {
        var vectors = await TestVectors.ReadAsync("CoseVectors.cs", cancellationToken);
        foreach (var (name, hex) in vectors)
            seeds.Write(name, TestVectors.DecodeHex(hex));

        var serializer = FuzzServices.Get<ICoseSerializer>();
        var keyConverter = FuzzServices.Get<ICoseKeyConverter>();
        var factory = FuzzServices.Get<ISecretKeyFactory>();

        seeds.Write(
            "mac0",
            serializer.EncodeMac0(
                "content"u8,
                new CoseCredentials(FuzzServices.Key, CoseAlgorithms.HmacSha256),
                new CoseEncodingParameters()
            )
        );
        seeds.Write(
            "encrypt0",
            serializer.EncodeEncrypt0(
                "content"u8,
                new CoseCredentials(FuzzServices.Key, CoseAlgorithms.A256Gcm),
                new CoseEncodingParameters()
            )
        );

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = factory.CreateEccPublicKey(new KeyMetadata { KeyId = "ec" }, ecdsa);
        seeds.Write("cose-key", keyConverter.WritePublicKey(publicKey));
        seeds.Write("cose-key-set", keyConverter.WritePublicKeySet([publicKey]));
    }

    /// <summary>
    /// Gets whether the documentation of the COSE serializer and key converter names an exception.
    /// </summary>
    /// <param name="exception">The exception the read threw.</param>
    /// <returns><see langword="true"/> for a <see cref="CoseException"/>; otherwise, <see langword="false"/>.</returns>
    private static bool IsDocumented(Exception exception) => exception is CoseException;
}
