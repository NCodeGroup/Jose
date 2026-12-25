// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Jose;

/// <summary>
/// Proves that a key a key management service holds also holds the private half of the public key the service returned.
/// The key's row selects the proof. A signature algorithm signs 32 random bytes through the service, which
/// <see cref="Algorithms.SignatureAlgorithm.SignAsync"/> verifies with the public half; an ML-DSA key is proved this
/// way by the signature algorithm its row names. An SLH-DSA key signs 32 random bytes through the service, and the
/// prover verifies the signature with the public half. A key-management algorithm decrypts 32 random bytes that are
/// encrypted to the public half as a compact JWE (<c>A256GCM</c>). An ML-KEM key decapsulates a ciphertext that is
/// encapsulated to the public half, and the service must return the same shared secret.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1578 decision 3, and ADR-1604 decision 7 in NCodeGroup/Secrets.
[PublicAPI]
public interface IRemoteKeyProver
{
    /// <summary>
    /// Proves that the key holds the private half of its public half.
    /// </summary>
    /// <param name="secretKey">The <c>IRemoteSecretKey</c> to prove.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the key is proved.</returns>
    /// <remarks>
    /// Throws <c>RemoteKeyRefusedException</c> when the key's algorithm is not a registered signature or key-management
    /// algorithm, or the signature, the decryption or the decapsulation does not prove that the key holds the private
    /// half.
    /// </remarks>
    /// <exception cref="ArgumentException">The key is not an <c>IRemoteSecretKey</c>.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// The platform's cryptography does not support the key's algorithm, so the proof can't run on this host.
    /// </exception>
    ValueTask ProveAsync(SecretKey secretKey, CancellationToken cancellationToken);
}
