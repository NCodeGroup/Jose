// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.RemoteKeys;

/// <summary>
/// Describes one row of the mapping from a JOSE key management algorithm to the way a key management service creates a
/// key and agrees a shared secret with it.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
[PublicAPI]
public sealed record RemoteKeyAgreementAlgorithm : RemoteKeyAlgorithm
{
    /// <summary>
    /// Gets the key management service's name for the key agreement algorithm, used when the service agrees a shared
    /// secret.
    /// </summary>
    public required string KeyAgreementAlgorithm { get; init; }

    /// <inheritdoc />
    public override string Use => SecretKeyUses.Encryption;
}
