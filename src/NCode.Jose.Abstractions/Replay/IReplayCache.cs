// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Replay;

/// <summary>
/// Records the keys of the tokens and proofs a validator has accepted, so a second presentation is refused. A host of
/// several instances registers its own over a shared store with an atomic add-if-absent, such as Redis's <c>SET</c>
/// with <c>NX</c> and <c>PXAT</c>.
/// </summary>
// See ADR-1628.
[PublicAPI]
public interface IReplayCache
{
    /// <summary>
    /// Adds <paramref name="key"/> with an entry kept until <paramref name="expiresAt"/>, only when no unexpired entry
    /// holds it, in one atomic operation: of concurrent calls with one key, at most one answers <see langword="true"/>.
    /// Keys are compared ordinally, and an entry whose expiry has passed counts as absent.
    /// </summary>
    /// <param name="key">The replay key, which the validator builds from a hash of the token's or proof's parts.</param>
    /// <param name="expiresAt">The last instant the entry must be kept.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns><see langword="true"/> when the cache recorded <paramref name="key"/>; <see langword="false"/> when an
    /// unexpired entry already holds it, which is left as it is.</returns>
    /// <exception cref="Exception">The cache cannot answer. An implementation throws rather than answer for a key it
    /// could not check, and the validator then fails closed.</exception>
    ValueTask<bool> TryAddAsync(
        string key,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken
    );
}
