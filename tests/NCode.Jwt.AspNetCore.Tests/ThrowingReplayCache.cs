// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Replay;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// A replay cache that cannot answer: every call returns a faulted task, as an unreachable cache does.
/// </summary>
internal sealed class ThrowingReplayCache : IReplayCache
{
    /// <inheritdoc />
    public ValueTask<bool> TryAddAsync(
        string key,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromException<bool>(
            new InvalidOperationException("The replay cache is unreachable.")
        );
}
