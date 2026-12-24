// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Json;
using NCode.Jose.Replay;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="TokenReplayRequirement"/> by adding the token's replay key to the <see cref="IReplayCache"/>, so
/// a second presentation fails with <see cref="JwtValidationFailureCodes.TokenReplayed"/>. It runs last and adds the
/// key only when nothing has failed and no other requirement is pending.
/// </summary>
/// <param name="replayCache">The <see cref="IReplayCache"/> that records the accepted tokens.</param>
// See ADR-1629, ADR-1630 and ADR-1716.
internal class TokenReplayRequirementHandler(IReplayCache replayCache)
    : JwtValidationHandler<TokenReplayRequirement>
{
    /// <summary>
    /// The purpose that starts a JWT's replay key, which keeps it apart from a DPoP proof's key in a shared cache.
    /// </summary>
    private const string KeyPrefix = "jwt:";

    /// <summary>
    /// The size, in bytes, of the big-endian unsigned length written before each part of the key.
    /// </summary>
    private const int LengthPrefixSize = 4;

    /// <summary>
    /// Gets the second added after the clock skew, since the lifetime handler reads the time in whole seconds.
    /// </summary>
    private static TimeSpan OneSecond { get; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Gets the <see cref="IReplayCache"/> that records the accepted tokens.
    /// </summary>
    private IReplayCache ReplayCache { get; } = replayCache;

    /// <inheritdoc />
    protected override async ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TokenReplayRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        // Judged last: a token another check refuses, or leaves pending, takes no entry (ADR-1629 decision 7). A
        // requirement added twice is judged once, since equal records share one pending entry.
        if (context.HasFailed || !IsOnlyReplayPending(context, requirement))
            return;

        var payload = context.DecodedJwt.Payload;
        if (
            !TryGetNonEmptyString(payload, JoseClaimNames.Payload.Iss, out var issuer)
            || !TryGetNonEmptyString(payload, JoseClaimNames.Payload.Jti, out var jti)
        )
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                "A token checked for replay must carry a non-empty string 'iss' and 'jti'."
            );
            return;
        }

        if (!payload.TryGetPropertyNumericDate(JoseClaimNames.Payload.Exp, out var expires))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidLifetime,
                "The token is missing an expiration time."
            );
            return;
        }

        var key = CreateKey(issuer, jti);
        var expiresAt = GetExpiresAt(context, expires);

        bool added;
        try
        {
            var addTask = requirement.Partition is { } partition
                ? ReplayCache.TryAddAsync(partition, key, expiresAt, cancellationToken)
                : ReplayCache.TryAddAsync(key, expiresAt, cancellationToken);
            added = await addTask.ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            throw new JwtValidationException(
                "The replay cache could not answer, so the token's replay was not checked.",
                exception
            )
            {
                FailureCode = JwtValidationFailureCodes.ReplayCacheUnavailable,
            };
        }

        if (added)
            context.Succeed(requirement);
        else
            context.Fail(
                JwtValidationFailureCodes.TokenReplayed,
                "The token has already been presented."
            );
    }

    /// <summary>
    /// Gets whether <paramref name="requirement"/> is pending and every other pending requirement is a
    /// <see cref="TokenReplayRequirement"/>, so the token has passed every other check.
    /// </summary>
    /// <param name="context">The context whose pending requirements are read.</param>
    /// <param name="requirement">The requirement being judged.</param>
    /// <returns>Whether only replay requirements, <paramref name="requirement"/> among them, are pending.</returns>
    private static bool IsOnlyReplayPending(
        JwtValidationContext context,
        TokenReplayRequirement requirement
    )
    {
        var isPending = false;
        foreach (var pending in context.PendingRequirements)
        {
            if (pending is not TokenReplayRequirement replay)
                return false;

            isPending |= replay.Equals(requirement);
        }

        return isPending;
    }

    /// <summary>
    /// Reads a payload claim that must be a non-empty JSON string.
    /// </summary>
    /// <param name="payload">The token's payload.</param>
    /// <param name="claimName">The claim's name.</param>
    /// <param name="value">The claim's value, when the method returns <see langword="true"/>.</param>
    /// <returns>Whether the claim is a non-empty string.</returns>
    private static bool TryGetNonEmptyString(
        JsonElement payload,
        string claimName,
        [NotNullWhen(true)] out string? value
    )
    {
        value = null;
        if (
            !payload.TryGetProperty(claimName, out var element)
            || element.ValueKind != JsonValueKind.String
        )
            return false;

        value = element.GetString();
        return !string.IsNullOrEmpty(value);
    }

    // See ADR-1629 decision 4.
    /// <summary>
    /// Gets the last instant the token is accepted: <c>exp</c> plus the largest lifetime clock skew and one second,
    /// saturating at <see cref="DateTimeOffset.MaxValue"/>.
    /// </summary>
    /// <param name="context">The context, whose requirements give the clock skews.</param>
    /// <param name="expires">The token's <c>exp</c>.</param>
    /// <returns>The entry's expiry.</returns>
    private static DateTimeOffset GetExpiresAt(JwtValidationContext context, DateTimeOffset expires)
    {
        var clockSkew = TimeSpan.Zero;
        foreach (var requirement in context.Requirements)
        {
            if (requirement is TokenLifetimeRequirement lifetime && lifetime.ClockSkew > clockSkew)
                clockSkew = lifetime.ClockSkew;
        }

        var skewedEnd = ClockSkewBounds.GetLatestEnd(expires, clockSkew);
        return ClockSkewBounds.GetLatestEnd(skewedEnd, OneSecond);
    }

    // See ADR-1629 decision 1.
    /// <summary>
    /// Builds the replay key: <c>jwt:</c> and the base64url SHA-256 of the length-prefixed parts.
    /// </summary>
    /// <param name="issuer">The token's <c>iss</c>.</param>
    /// <param name="jti">The token's <c>jti</c>.</param>
    /// <returns>The replay key.</returns>
    private static string CreateKey(string issuer, string jti)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendPart(hash, issuer);
        AppendPart(hash, jti);

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        hash.GetHashAndReset(digest);
        var encoded = BinaryTextEncoding.EncodeToString(digest, BinaryTextFormat.Base64UrlStrict);
        return KeyPrefix + encoded;
    }

    /// <summary>
    /// Appends a part's UTF-8 byte length, as a 4-byte big-endian unsigned integer, then its UTF-8 bytes.
    /// </summary>
    /// <param name="hash">The hash being computed.</param>
    /// <param name="part">The part to append.</param>
    private static void AppendPart(IncrementalHash hash, string part)
    {
        var bytes = SecureEncoding.UTF8.GetBytes(part);
        Span<byte> lengthPrefix = stackalloc byte[LengthPrefixSize];
        BinaryPrimitives.WriteUInt32BigEndian(lengthPrefix, (uint)bytes.Length);
        hash.AppendData(lengthPrefix);
        hash.AppendData(bytes);
    }
}
