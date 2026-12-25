// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Replay;

/// <summary>
/// Contains the options of the in-memory <see cref="IReplayCache"/> that <c>AddJoseLibrary</c> registers.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1628 decision 5.
[PublicAPI]
public sealed class MemoryReplayCacheOptions
{
    /// <summary>
    /// Gets or sets the most entries the cache holds, at least 1; a full cache throws rather than evict an unexpired
    /// entry. The default value is 100 000.
    /// </summary>
    public int MaxEntries { get; set; } = 100_000;
}
