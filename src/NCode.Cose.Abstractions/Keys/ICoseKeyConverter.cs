// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Cose.Keys;

/// <summary>
/// Reads and writes public COSE_Key and COSE_KeySet structures (RFC 9052 §7) through the registered secret key types,
/// and reads symmetric COSE_Key structures with their Base IV. The public key members handle public keys only: a
/// COSE_Key that carries private key material is refused, and a key with no public form is never written. The
/// <c>kid</c> of a COSE_Key becomes the key's <c>KeyId</c> through <see cref="CoseKeyIdentifiers"/>, and a key's
/// <c>KeyId</c> is written the same way.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409 and ADR-1740.
[PublicAPI]
public interface ICoseKeyConverter
{
    /// <summary>
    /// Reads one public COSE_Key.
    /// </summary>
    /// <param name="encodedKey">The encoded COSE_Key map.</param>
    /// <returns>The key.</returns>
    /// <exception cref="CoseException">The key is malformed, carries private key material, is of an unregistered key
    /// type or curve, or cannot be imported.</exception>
    SecretKey ReadPublicKey(ReadOnlyMemory<byte> encodedKey);

    /// <summary>
    /// Reads a COSE_KeySet. A key of an unregistered key type, curve or algorithm is skipped, as a JSON Web Key Set
    /// reader skips a key it cannot use; any other failure is thrown.
    /// </summary>
    /// <param name="encodedKeySet">The encoded array of COSE_Key maps.</param>
    /// <returns>The keys that can be used.</returns>
    /// <exception cref="CoseException">The key set or one of its keys is malformed.</exception>
    IReadOnlyList<SecretKey> ReadPublicKeySet(ReadOnlyMemory<byte> encodedKeySet);

    /// <summary>
    /// Reads one symmetric COSE_Key (RFC 9053 §6.1) with the Base IV (RFC 9052 §3.1) it carries. Its <c>kid</c>,
    /// <c>alg</c> and <c>key_ops</c> become the key's metadata, and a parameter of another label is ignored.
    /// </summary>
    /// <param name="encodedKey">The encoded COSE_Key map.</param>
    /// <returns>The secret key and its Base IV.</returns>
    /// <exception cref="CoseException">The key is malformed, is not of the <c>Symmetric</c> key type, carries no key
    /// value, or names an unregistered algorithm or an unknown key operation.</exception>
    CoseSymmetricKey ReadSymmetricKey(ReadOnlyMemory<byte> encodedKey);

    /// <summary>
    /// Writes the public half of a key as a COSE_Key.
    /// </summary>
    /// <param name="secretKey">The key.</param>
    /// <returns>The encoded COSE_Key map.</returns>
    /// <exception cref="ArgumentException">The key has no public form or is of a key type that is not
    /// registered.</exception>
    byte[] WritePublicKey(SecretKey secretKey);

    /// <summary>
    /// Writes the public halves of keys as a COSE_KeySet.
    /// </summary>
    /// <param name="secretKeys">The keys.</param>
    /// <returns>The encoded array of COSE_Key maps.</returns>
    /// <exception cref="ArgumentException">A key has no public form or is of a key type that is not
    /// registered.</exception>
    byte[] WritePublicKeySet(IReadOnlyCollection<SecretKey> secretKeys);
}
