// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.RemoteKeys;

/// <summary>
/// Describes the keys for a <see cref="IRemoteKeyProvider"/> to list.
/// </summary>
// See [NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md).
[PublicAPI]
public sealed class RemoteKeyListRequest
{
    /// <summary>
    /// Gets the name of the deployment whose keys to list.
    /// </summary>
    public required string Deployment { get; init; }
}
