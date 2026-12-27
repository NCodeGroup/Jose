// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using FsCheck;
using FsCheck.Fluent;
using FsCheck.Xunit;
using NCode.Jose.EdDsa.Math;

namespace NCode.Jose.EdDsa.Tests.Math;

/// <summary>
/// Checks the clean-room Ed25519 (RFC 8032) on the seeds, messages and bytes FsCheck generates: a signature verifies
/// under its key and message, a changed signature or message does not, and bytes that are no signature are refused
/// without an exception.
/// </summary>
// See project-template ADR-0911 and ADR-1724.
public class Ed25519PropertyTests
{
    /// <summary>
    /// The seed and odd gamma that replay one fixed run of each property.
    /// </summary>
    private const string Replay = "1594,1597";

    /// <summary>
    /// Gets the generator of 32-byte seeds and of messages whose length FsCheck's size sets, the empty one included.
    /// </summary>
    private static Arbitrary<(byte[] Seed, byte[] Message)> SeedAndMessage { get; } =
        Gen.Zip(
                Gen.ArrayOf(ArbMap.Default.GeneratorFor<byte>(), Ed25519.SeedSize),
                Gen.ArrayOf(ArbMap.Default.GeneratorFor<byte>())
            )
            .ToArbitrary();

    /// <summary>
    /// Signs a message with a seed and returns the public key and the signature.
    /// </summary>
    /// <param name="seed">The 32-byte private seed.</param>
    /// <param name="message">The message to sign.</param>
    /// <returns>The public key and the signature.</returns>
    private static (byte[] PublicKey, byte[] Signature) Sign(byte[] seed, byte[] message)
    {
        var publicKey = new byte[Ed25519.PublicKeySize];
        Ed25519.GeneratePublicKey(seed, publicKey);
        var signature = new byte[Ed25519.SignatureSize];
        Ed25519.Sign(seed, message, signature);
        return (publicKey, signature);
    }

    #region Verify Tests

    [Property(Replay = Replay)]
    public Property Verify_WhenSignedWithTheSeed_ReturnsTrue() =>
        Prop.ForAll(SeedAndMessage, input =>
        {
            var (publicKey, signature) = Sign(input.Seed, input.Message);
            return Ed25519.Verify(publicKey, input.Message, signature);
        });

    [Property(Replay = Replay)]
    public Property Verify_WhenOneBitOfTheSignatureChanges_ReturnsFalse() =>
        Prop.ForAll(
            SeedAndMessage,
            Gen.Choose(0, (Ed25519.SignatureSize * 8) - 1).ToArbitrary(),
            (input, bit) =>
            {
                var (publicKey, signature) = Sign(input.Seed, input.Message);
                signature[bit / 8] ^= (byte)(1 << (bit % 8));
                return !Ed25519.Verify(publicKey, input.Message, signature);
            }
        );

    [Property(Replay = Replay)]
    public Property Verify_WhenTheMessageChanges_ReturnsFalse() =>
        Prop.ForAll(SeedAndMessage, input =>
        {
            var (publicKey, signature) = Sign(input.Seed, input.Message);
            byte[] changed = [.. input.Message, 0x01];
            return !Ed25519.Verify(publicKey, changed, signature);
        });

    [Property(Replay = Replay)]
    public bool Verify_WhenTheKeyAndSignatureAreArbitraryBytes_ReturnsFalse(
        byte[] keySource,
        byte[] signatureSource,
        byte[] message
    )
    {
        // Hashes give bytes of the exact sizes, so the point and scalar decoding is reached and not a length check.
        var publicKey = SHA256.HashData(keySource);
        var signature = SHA512.HashData(signatureSource);
        return !Ed25519.Verify(publicKey, message, signature);
    }

    #endregion
}
