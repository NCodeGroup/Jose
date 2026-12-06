// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.Secrets.RemoteKeys;

/// <summary>
/// Provides lookup over the registered <see cref="IRemoteKeyProvider"/> instances. Code that only needs to know which
/// providers and rows exist reads <see cref="IRemoteKeyDescriptorCatalog"/> instead.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
// See ADR-1568.
[PublicAPI]
public interface IRemoteKeyProviderCatalog
{
    /// <summary>
    /// Looks up the provider with the specified name.
    /// </summary>
    /// <param name="name">The provider name, compared ordinally. See <see cref="RemoteKeyProviderNames"/>.</param>
    /// <param name="provider">When this method returns <c>true</c>, the matching provider.</param>
    /// <returns><c>true</c> when a provider is registered with the name; otherwise <c>false</c>.</returns>
    bool TryGetProvider(string name, [NotNullWhen(true)] out IRemoteKeyProvider? provider);
}
