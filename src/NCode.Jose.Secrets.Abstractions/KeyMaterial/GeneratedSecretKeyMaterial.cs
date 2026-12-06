// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose.Secrets.KeyTypes;

namespace NCode.Jose.Secrets.KeyMaterial;

/// <summary>
/// Describes the key material a <see cref="ISecretKeyTypeDescriptor"/> generated and wrote to its caller's writer. The
/// instance owns its <see cref="SecretMaterial"/>, and disposing it zeroes that material.
/// </summary>
// See ADR-1572.
[PublicAPI]
public sealed class GeneratedSecretKeyMaterial : IDisposable
{
    /// <summary>
    /// Gets the actual size, in bits, of the generated key material (which may be normalized from the request).
    /// </summary>
    public required int KeySizeBits { get; init; }

    /// <summary>
    /// Gets the encoding of the stored material. See <see cref="SecretEncodings"/> for possible values.
    /// </summary>
    // See ADR-1560.
    public required string SecretEncoding { get; init; }

    /// <summary>
    /// Gets the one-time unprotected key material as base64url text in a <see cref="Secret{T}"/>, which never prints it
    /// and is zeroed when this instance is disposed, or <c>null</c> when the key has no externally-held material to
    /// reveal. Populated only for symmetric keys; asymmetric private keys are never surfaced.
    /// </summary>
    // See [NCodeGroup/identity ADR-1050](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1050-a-secret-is-generated-by-the-server-revealed-once-and-never-cached.md) and ADR-1572.
    public required Secret<char>? SecretMaterial { get; init; }

    /// <summary>
    /// Gets the base64url-encoded <c>SubjectPublicKeyInfo</c> DER of the generated key's public half, or <c>null</c>
    /// when the key has no public half (a symmetric key).
    /// </summary>
    // See [NCodeGroup/identity ADR-1268](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1268-an-asymmetric-secrets-public-key-is-stored-beside-it-and-read-without-its-private-key.md).
    public required string? PublicKey { get; init; }

    /// <summary>
    /// Zeroes and releases the <see cref="SecretMaterial"/>. Calling this method more than once has no further effect.
    /// </summary>
    public void Dispose() => SecretMaterial?.Dispose();
}
