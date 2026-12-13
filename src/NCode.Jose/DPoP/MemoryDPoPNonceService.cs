// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Buffers;

namespace NCode.Jose.DPoP;

/// <summary>
/// Provides the in-memory <see cref="IDPoPNonceService"/> that <c>AddJoseLibrary</c> registers, which serves one
/// instance and rotates its nonce every <see cref="DPoPNonceOptions.RotationPeriod"/>, still accepting the replaced
/// nonce until it is twice that old.
/// </summary>
/// <param name="timeProvider">The <see cref="System.TimeProvider"/> that gives the current time.</param>
/// <param name="options">The options that set the rotation period.</param>
// See ADR-1631 decisions 3 to 5.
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
    /// Gets how long a nonce stays current before the next call replaces it.
    /// </summary>
    private TimeSpan RotationPeriod { get; } = options.Value.RotationPeriod;

    /// <summary>
    /// Gets the lock that guards <see cref="CurrentNonce"/>, <see cref="CurrentCreatedAt"/>,
    /// <see cref="PreviousNonce"/>, and <see cref="PreviousCreatedAt"/>.
    /// </summary>
    private Lock Gate { get; } = new();

    /// <summary>
    /// Gets or sets the current nonce, or <see langword="null"/> before the first call. Read and written only under
    /// <see cref="Gate"/>.
    /// </summary>
    private string? CurrentNonce { get; set; }

    /// <summary>
    /// Gets or sets the instant <see cref="CurrentNonce"/> was made. Read and written only under <see cref="Gate"/>.
    /// </summary>
    private DateTimeOffset CurrentCreatedAt { get; set; }

    /// <summary>
    /// Gets or sets the nonce that <see cref="CurrentNonce"/> replaced, or <see langword="null"/> when none has been
    /// replaced. Read and written only under <see cref="Gate"/>.
    /// </summary>
    private string? PreviousNonce { get; set; }

    /// <summary>
    /// Gets or sets the instant <see cref="PreviousNonce"/> was made. Read and written only under
    /// <see cref="Gate"/>.
    /// </summary>
    private DateTimeOffset PreviousCreatedAt { get; set; }

    /// <inheritdoc />
    public ValueTask<string> IssueNonceAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var now = TimeProvider.GetUtcNow();
        lock (Gate)
        {
            var nonce = GetCurrentNonce(now);
            return ValueTask.FromResult(nonce);
        }
    }

    /// <inheritdoc />
    public ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
        string? nonce,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var now = TimeProvider.GetUtcNow();
        lock (Gate)
        {
            var current = GetCurrentNonce(now);

            DPoPNonceValidationResult result;
            if (string.Equals(nonce, current, StringComparison.Ordinal))
                result = DPoPNonceValidationResult.Success(null);
            // A client that holds the replaced nonce is accepted and moves on to the current one (RFC 9449 §8.2).
            else if (IsPreviousNonce(nonce, now))
                result = DPoPNonceValidationResult.Success(current);
            else
                result = DPoPNonceValidationResult.Fail(current);

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>
    /// Determines whether <paramref name="nonce"/> is the replaced nonce and is still under twice the rotation period
    /// old. The caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="nonce">The nonce to check.</param>
    /// <param name="now">The current time.</param>
    /// <returns><see langword="true"/> when the replaced nonce is still accepted.</returns>
    private bool IsPreviousNonce(string? nonce, DateTimeOffset now) =>
        PreviousNonce is not null
        && string.Equals(nonce, PreviousNonce, StringComparison.Ordinal)
        && now - PreviousCreatedAt < RotationPeriod * 2;

    /// <summary>
    /// Gets the current nonce, first replacing it with a fresh one when it is older than the rotation period. The
    /// caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="now">The current time.</param>
    /// <returns>The current nonce.</returns>
    private string GetCurrentNonce(DateTimeOffset now)
    {
        if (CurrentNonce is { } current && now - CurrentCreatedAt <= RotationPeriod)
            return current;

        PreviousNonce = CurrentNonce;
        PreviousCreatedAt = CurrentCreatedAt;

        var nonce = CreateNonce();
        CurrentNonce = nonce;
        CurrentCreatedAt = now;
        return nonce;
    }

    /// <summary>
    /// Makes a nonce from random bytes.
    /// </summary>
    /// <returns>The nonce, encoded in base64url.</returns>
    private static string CreateNonce()
    {
        Span<byte> bytes = stackalloc byte[NonceSizeBytes];
        RandomNumberGenerator.Fill(bytes);
        return BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.Base64UrlStrict);
    }
}
