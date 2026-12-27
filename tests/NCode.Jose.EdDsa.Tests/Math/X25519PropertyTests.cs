// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using FsCheck;
using FsCheck.Fluent;
using FsCheck.Xunit;
using NCode.Jose.EdDsa.Math;

namespace NCode.Jose.EdDsa.Tests.Math;

/// <summary>
/// Checks the clean-room X25519 (RFC 7748) on the private keys and u-coordinates FsCheck generates: two parties agree
/// on one shared secret, and any 32-byte u-coordinate is a valid input.
/// </summary>
// See project-template ADR-0911 and ADR-1724.
public class X25519PropertyTests
{
    /// <summary>
    /// The seed and odd gamma that replay one fixed run of each property.
    /// </summary>
    private const string Replay = "1594,1597";

    /// <summary>
    /// Gets the generator of 32-byte values: private keys and u-coordinates.
    /// </summary>
    private static Arbitrary<byte[]> ThirtyTwoBytes { get; } =
        Gen.ArrayOf(ArbMap.Default.GeneratorFor<byte>(), X25519.PrivateKeySize).ToArbitrary();

    #region TryAgree Tests

    [Property(Replay = Replay)]
    public Property TryAgree_WhenEachPartyUsesThePeersPublicKey_AgreesOnOneSecret() =>
        Prop.ForAll(ThirtyTwoBytes, ThirtyTwoBytes, (privateKeyA, privateKeyB) =>
        {
            var publicKeyA = new byte[X25519.PublicKeySize];
            var publicKeyB = new byte[X25519.PublicKeySize];
            X25519.GeneratePublicKey(privateKeyA, publicKeyA);
            X25519.GeneratePublicKey(privateKeyB, publicKeyB);
            var secretA = new byte[X25519.SharedSecretSize];
            var secretB = new byte[X25519.SharedSecretSize];
            var agreedA = X25519.TryAgree(privateKeyA, publicKeyB, secretA);
            var agreedB = X25519.TryAgree(privateKeyB, publicKeyA, secretB);
            return agreedA && agreedB && secretA.AsSpan().SequenceEqual(secretB);
        });

    #endregion

    #region ScalarMult Tests

    [Property(Replay = Replay)]
    public Property ScalarMult_WhenTheUCoordinateIsArbitrary_WritesNothingPastTheSharedSecret() =>
        Prop.ForAll(ThirtyTwoBytes, ThirtyTwoBytes, (scalar, u) =>
        {
            var output = new byte[X25519.SharedSecretSize + 1];
            output[X25519.SharedSecretSize] = 0xFF;
            X25519.ScalarMult(scalar, u, output);
            return output[X25519.SharedSecretSize] == 0xFF;
        });

    #endregion
}
