// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Jose.Secrets.KeyTypes;

/// <summary>
/// Provides the default implementation of <see cref="ISecretKeyTypeCatalog"/>, indexing the registered
/// <see cref="ISecretKeyTypeDescriptor"/> instances by key type. When multiple descriptors share a key type
/// (for example an application-registered override), the last one registered wins.
/// </summary>
internal sealed class DefaultSecretKeyTypeCatalog : ISecretKeyTypeCatalog
{
    private FrozenDictionary<string, ISecretKeyTypeDescriptor> DescriptorsByKeyType { get; }

    /// <inheritdoc />
    public IReadOnlyCollection<ISecretKeyTypeDescriptor> Descriptors { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultSecretKeyTypeCatalog"/> class.
    /// </summary>
    /// <param name="descriptors">The registered secret key-type descriptors.</param>
    public DefaultSecretKeyTypeCatalog(IEnumerable<ISecretKeyTypeDescriptor> descriptors)
    {
        var map = new Dictionary<string, ISecretKeyTypeDescriptor>(StringComparer.Ordinal);
        foreach (var descriptor in descriptors)
        {
            map[descriptor.KeyType] = descriptor;
        }

        DescriptorsByKeyType = map.ToFrozenDictionary(StringComparer.Ordinal);
        Descriptors = DescriptorsByKeyType.Values;
    }

    /// <inheritdoc />
    public bool TryGet(
        string keyType,
        [NotNullWhen(true)] out ISecretKeyTypeDescriptor? descriptor
    ) => DescriptorsByKeyType.TryGetValue(keyType, out descriptor);
}
