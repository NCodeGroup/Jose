// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the fuzz targets by name, one per parser that reads untrusted input.
/// </summary>
// See ADR-1692 decision 2.
internal static class FuzzTargets
{
    /// <summary>
    /// Gets the targets by their names. A target is its methods alone, so building this runs none of the packages'
    /// code, which once instrumented runs only under libFuzzer.
    /// </summary>
    private static FrozenDictionary<string, FuzzTarget> Targets { get; } =
        new Dictionary<string, FuzzTarget>(StringComparer.Ordinal)
        {
            [BearerTokenTarget.Name] = new(
                BearerTokenTarget.Run,
                BearerTokenTarget.WriteSeedsAsync
            ),
            [CborTarget.Name] = new(CborTarget.Run, CborTarget.WriteSeedsAsync),
            [CoseTarget.Name] = new(CoseTarget.Run, CoseTarget.WriteSeedsAsync),
            [CwtTarget.Name] = new(CwtTarget.Run, CwtTarget.WriteSeedsAsync),
            [DPoPTarget.Name] = new(DPoPTarget.Run, DPoPTarget.WriteSeedsAsync),
            [DPoPHttpTarget.Name] = new(DPoPHttpTarget.Run, DPoPHttpTarget.WriteSeedsAsync),
            [JoseTarget.Name] = new(JoseTarget.Run, JoseTarget.WriteSeedsAsync),
            [JoseAsymTarget.Name] = new(JoseAsymTarget.Run, JoseAsymTarget.WriteSeedsAsync),
            [JweZipTarget.Name] = new(JweZipTarget.Run, JweZipTarget.WriteSeedsAsync),
            [JwkTarget.Name] = new(JwkTarget.Run, JwkTarget.WriteSeedsAsync),
            [JwtTarget.Name] = new(JwtTarget.Run, JwtTarget.WriteSeedsAsync),
            [ProviderMetadataTarget.Name] = new(
                ProviderMetadataTarget.Run,
                ProviderMetadataTarget.WriteSeedsAsync
            ),
            [SdJwtTarget.Name] = new(SdJwtTarget.Run, SdJwtTarget.WriteSeedsAsync),
            [StatusListTarget.Name] = new(StatusListTarget.Run, StatusListTarget.WriteSeedsAsync),
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Gets the names of the targets, in ordinal order.
    /// </summary>
    public static IEnumerable<string> Names => Targets.Keys.Order(StringComparer.Ordinal);

    /// <summary>
    /// Gets the target that a name names.
    /// </summary>
    /// <param name="name">The target's name.</param>
    /// <param name="target">When this method returns <see langword="true"/>, the target.</param>
    /// <returns><see langword="true"/> when a target has the name; otherwise, <see langword="false"/>.</returns>
    public static bool TryGet(string name, [NotNullWhen(true)] out FuzzTarget? target) =>
        Targets.TryGetValue(name, out target);
}
