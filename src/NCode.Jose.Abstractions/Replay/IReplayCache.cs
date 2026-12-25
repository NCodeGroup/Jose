// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Jose.Replay;

/// <summary>
/// Records the keys of the tokens and proofs a validator has accepted, so a second presentation is refused. A host of
/// several instances registers its own over a shared store with an atomic add-if-absent, such as Redis's <c>SET</c>
/// with <c>NX</c> and <c>PXAT</c>. A host that serves several tenants keeps their keys apart with the partitioned
/// <c>TryAddAsync</c>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1628 and ADR-1716.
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

    /// <summary>
    /// Adds <paramref name="key"/> in one partition, such as a tenant, with an entry kept until
    /// <paramref name="expiresAt"/>, only when no unexpired entry of that partition holds it, as the unpartitioned
    /// <c>TryAddAsync</c> does: one key in two partitions is two entries. The empty partition is the unpartitioned
    /// cache. The default implementation adds, to the unpartitioned cache, <c>partition:</c>, the base64url of the
    /// partition's UTF-8, a colon and <paramref name="key"/>, so no two partitions share a key; a cache that keeps its
    /// partitions apart in another way overrides it.
    /// </summary>
    /// <param name="partition">The partition, or the empty string for the unpartitioned cache.</param>
    /// <param name="key">The replay key, which the validator builds from a hash of the token's or proof's parts.</param>
    /// <param name="expiresAt">The last instant the entry must be kept.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns><see langword="true"/> when the cache recorded <paramref name="key"/> in the partition;
    /// <see langword="false"/> when an unexpired entry of the partition already holds it.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="partition"/> or <paramref name="key"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="Exception">The cache cannot answer, and the validator then fails closed.</exception>
    ValueTask<bool> TryAddAsync(
        string partition,
        string key,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken
    )
    {
        var partitionKey = CreatePartitionKey(partition, key);
        return TryAddAsync(partitionKey, expiresAt, cancellationToken);
    }

    /// <summary>
    /// Creates the key an entry is stored under: the key itself for the empty partition, otherwise the key prefixed
    /// with the base64url of the partition, so partitions never collide.
    /// </summary>
    /// <param name="partition">The partition, or the empty string for the unpartitioned cache.</param>
    /// <param name="key">The key of the entry.</param>
    /// <returns>The key to store.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="partition"/> or <paramref name="key"/> is
    /// <see langword="null"/>.</exception>
    private static string CreatePartitionKey(string partition, string key)
    {
        ArgumentNullException.ThrowIfNull(partition);
        ArgumentNullException.ThrowIfNull(key);

        if (partition.Length == 0)
            return key;

        var bytes = SecureEncoding.UTF8.GetBytes(partition);
        var encoded = BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.Base64UrlStrict);
        return $"partition:{encoded}:{key}";
    }
}
