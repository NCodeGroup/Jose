// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.RemoteKeys;

/// <summary>
/// Contributes descriptors of remote key providers and rows to the open mapping from JOSE signature algorithms to key
/// management service operations. A package registers a source, so anyone adds rows by registering one.
/// </summary>
// See ADR-1568.
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
[PublicAPI]
public interface IRemoteKeyDescriptorSource
{
    /// <summary>
    /// Gets the remote key providers that the source describes. A source that only adds rows describes none.
    /// </summary>
    IEnumerable<RemoteKeyProviderDescriptor> Providers { get; }

    /// <summary>
    /// Gets the rows of every kind that the source contributes.
    /// </summary>
    IEnumerable<RemoteKeyAlgorithm> Algorithms { get; }
}
