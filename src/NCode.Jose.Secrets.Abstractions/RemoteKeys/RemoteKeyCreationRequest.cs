// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.RemoteKeys;

/// <summary>
/// Describes a key for a <see cref="IRemoteKeyProvider"/> to create.
/// </summary>
// See ADR-1568.
// See ADR-1574.
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
// See [NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md).
[PublicAPI]
public sealed class RemoteKeyCreationRequest
{
    /// <summary>
    /// Gets the identifier of the owner, such as a tenant, whose key to create.
    /// </summary>
    public required string OwnerId { get; init; }

    /// <summary>
    /// Gets the identifier of the secret that the key belongs to.
    /// </summary>
    public required string SecretId { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that selects the key's type, size and curve.
    /// </summary>
    public required RemoteKeyAlgorithm Algorithm { get; init; }

    /// <summary>
    /// Gets the name of the stable key in the key management service whose versions are one owner's successive keys for
    /// one algorithm and key specification. It is a valid key name for every provider. The caller names its groups, such
    /// as with a prefix of its own, so a group never names another application's key in the location.
    /// </summary>
    public required string GroupName { get; init; }

    /// <summary>
    /// Gets the name of the deployment, which the key carries as a tag or label.
    /// </summary>
    public required string Deployment { get; init; }
}
