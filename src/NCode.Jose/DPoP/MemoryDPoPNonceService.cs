// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using NCode.Buffers;

namespace NCode.Jose.DPoP;

/// <summary>
/// Provides the in-memory <see cref="IDPoPNonceService"/> that <c>AddJoseLibrary</c> registers, which serves one
/// instance and rotates its nonce every <see cref="DPoPNonceOptions.RotationPeriod"/>, still accepting the replaced
/// nonce until it is twice that old. Each partition has nonces of its own, kept for the life of the service.
/// </summary>
/// <param name="timeProvider">The <see cref="System.TimeProvider"/> that gives the current time.</param>
/// <param name="options">The options that set the rotation period.</param>
// See ADR-1631 decisions 3 to 5 and ADR-1716.
internal class MemoryDPoPNonceService(TimeProvider timeProvider, IOptions<DPoPNonceOptions> options)
    : IDPoPNonceService
{
    /// <summary>
    /// The number of random bytes in a nonce, which encode to 22 base64url characters.
    /// </summary>
    private const int NonceSizeBytes = 16;

    /// <summary>
    /// Gets the <see cref="System.TimeProvider"/> that gives the current time.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets how long a nonce stays current before it is replaced.
    /// </summary>
    private TimeSpan RotationPeriod { get; } = options.Value.RotationPeriod;

    /// <summary>
    /// Gets the nonces of the empty partition, the unpartitioned service.
    /// </summary>
    private NonceState DefaultState { get; } = new();

    /// <summary>
    /// Gets the nonces of each other partition, by its name, compared ordinally.
    /// </summary>
    private ConcurrentDictionary<string, NonceState> PartitionStates { get; } =
        new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<string> IssueNonceAsync(CancellationToken cancellationToken) =>
        IssueNonceAsync(string.Empty, cancellationToken);

    /// <inheritdoc />
    public ValueTask<string> IssueNonceAsync(string partition, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var state = GetState(partition);
        var now = TimeProvider.GetUtcNow();
        lock (state.Gate)
        {
            var nonce = GetCurrentNonce(state, now);
            return ValueTask.FromResult(nonce);
        }
    }

    /// <inheritdoc />
    public ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
        string? nonce,
        CancellationToken cancellationToken
    ) => ValidateNonceAsync(string.Empty, nonce, cancellationToken);

    /// <inheritdoc />
    public ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
        string partition,
        string? nonce,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var state = GetState(partition);
        var now = TimeProvider.GetUtcNow();
        lock (state.Gate)
        {
            var current = GetCurrentNonce(state, now);

            DPoPNonceValidationResult result;
            if (string.Equals(nonce, current, StringComparison.Ordinal))
                result = DPoPNonceValidationResult.Success(null);
            // A client that holds the replaced nonce is accepted and moves on to the current one (RFC 9449 §8.2).
            else if (IsPreviousNonce(state, nonce, now))
                result = DPoPNonceValidationResult.Success(current);
            else
                result = DPoPNonceValidationResult.Fail(current);

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>
    /// Gets the nonces of a partition, adding them the first time the partition is seen.
    /// </summary>
    /// <param name="partition">The partition, or the empty string for the unpartitioned service.</param>
    /// <returns>The partition's nonces.</returns>
    private NonceState GetState(string partition)
    {
        ArgumentNullException.ThrowIfNull(partition);

        return partition.Length == 0
            ? DefaultState
            : PartitionStates.GetOrAdd(partition, static _ => new NonceState());
    }

    /// <summary>
    /// Gets whether <paramref name="nonce"/> is a partition's replaced nonce and is less than twice the rotation
    /// period old. The caller holds the partition's gate.
    /// </summary>
    /// <param name="state">The partition's nonces.</param>
    /// <param name="nonce">The proof's nonce.</param>
    /// <param name="now">The current time.</param>
    /// <returns>Whether the replaced nonce is still accepted.</returns>
    private bool IsPreviousNonce(NonceState state, string? nonce, DateTimeOffset now) =>
        state.PreviousNonce is not null
        && string.Equals(nonce, state.PreviousNonce, StringComparison.Ordinal)
        && now - state.PreviousCreatedAt < RotationPeriod * 2;

    /// <summary>
    /// Gets a partition's current nonce, replacing it when it is older than the rotation period. The caller holds the
    /// partition's gate.
    /// </summary>
    /// <param name="state">The partition's nonces.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The current nonce.</returns>
    private string GetCurrentNonce(NonceState state, DateTimeOffset now)
    {
        if (state.CurrentNonce is { } current && now - state.CurrentCreatedAt <= RotationPeriod)
            return current;

        state.PreviousNonce = state.CurrentNonce;
        state.PreviousCreatedAt = state.CurrentCreatedAt;

        var nonce = CreateNonce();
        state.CurrentNonce = nonce;
        state.CurrentCreatedAt = now;
        return nonce;
    }

    /// <summary>
    /// Creates a random nonce of <see cref="NonceSizeBytes"/> bytes, base64url-encoded.
    /// </summary>
    /// <returns>The nonce.</returns>
    private static string CreateNonce()
    {
        return BinaryTextEncoding.CreateRandomString(
            NonceSizeBytes,
            BinaryTextFormat.Base64UrlStrict
        );
    }

    /// <summary>
    /// Holds one partition's current and replaced nonces and the gate that guards them.
    /// </summary>
    private sealed class NonceState
    {
        /// <summary>
        /// Gets the gate that serializes reads and rotations of the partition's nonces.
        /// </summary>
        public Lock Gate { get; } = new();

        /// <summary>
        /// Gets or sets the current nonce, or <see langword="null"/> before the first is created.
        /// </summary>
        public string? CurrentNonce { get; set; }

        /// <summary>
        /// Gets or sets when the current nonce was created.
        /// </summary>
        public DateTimeOffset CurrentCreatedAt { get; set; }

        /// <summary>
        /// Gets or sets the replaced nonce, or <see langword="null"/> before the first rotation.
        /// </summary>
        public string? PreviousNonce { get; set; }

        /// <summary>
        /// Gets or sets when the replaced nonce was created.
        /// </summary>
        public DateTimeOffset PreviousCreatedAt { get; set; }
    }
}
