// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Json;
using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="TokenStatusRequirement"/> by reading the token's <c>status.status_list</c> reference, fetching
/// and reading the status list token it names, and accepting the token only when its status is one the requirement
/// accepts (draft-ietf-oauth-status-list-21 §8 and §10). It runs after every other handler but the replay handler,
/// and acts only when nothing has failed and every pending requirement is a status or a replay one, so a token that
/// fails its own rules fetches no list and a revoked token takes no replay entry.
/// </summary>
/// <remarks>
/// Whatever stops the status list token from being read is reported with the one failure code
/// <see cref="JwtValidationFailureCodes.StatusListRejected"/>. The read's own code, such as an expired or oversized
/// list or a bad signature, is the <see cref="StatusListException.FailureCode"/> of the
/// <see cref="Exception.InnerException"/> of the <see cref="JwtValidationException"/> that carries it.
/// </remarks>
// See ADR-1651 decisions 3, 4 and 6.
internal sealed class TokenStatusRequirementHandler : JwtValidationHandler<TokenStatusRequirement>
{
    /// <summary>
    /// Fetches the status list token from the resolver of <paramref name="requirement"/>.
    /// </summary>
    /// <param name="requirement">The requirement that holds the resolver.</param>
    /// <param name="uri">The URI of the status list token.</param>
    /// <param name="cancellationToken">A token that cancels the fetch.</param>
    /// <returns>The bytes of the status list token, never empty.</returns>
    /// <exception cref="JwtValidationException">The resolver threw, other than for the caller's cancellation, or
    /// answered nothing: <see cref="JwtValidationFailureCodes.StatusListUnavailable"/>.</exception>
    private static async ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
        TokenStatusRequirement requirement,
        string uri,
        CancellationToken cancellationToken
    )
    {
        // See ADR-1651 decisions 1, 6 and 7: a resolver answers or throws, and whatever it throws, other than for the
        // caller's cancellation, fails the token closed as an outage. The exception stays the inner one, so a fault
        // in the resolver is reported with its cause, never hidden.
        ReadOnlyMemory<byte> answer;
        try
        {
            answer = await requirement
                .Resolver.ResolveAsync(uri, StatusListToken.JwtMediaType, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            throw new JwtValidationException(
                "The resolver could not answer, so the token's status was not checked.",
                exception
            )
            {
                FailureCode = JwtValidationFailureCodes.StatusListUnavailable,
            };
        }

        if (answer.IsEmpty)
        {
            throw new JwtValidationException(
                "The resolver answered an empty status list token, so the token's status was not checked."
            )
            {
                FailureCode = JwtValidationFailureCodes.StatusListUnavailable,
            };
        }

        return answer;
    }

    /// <summary>
    /// Reads the status list token that the resolver answered.
    /// </summary>
    /// <param name="context">The context that holds the service provider.</param>
    /// <param name="requirement">The requirement that holds the parameters and the limit.</param>
    /// <param name="uri">The URI the token's reference names.</param>
    /// <param name="answer">The bytes the resolver answered.</param>
    /// <param name="cancellationToken">A token that cancels the read.</param>
    /// <returns>The status list token.</returns>
    /// <exception cref="JwtValidationException">The answer is not UTF-8 or the token cannot be read:
    /// <see cref="JwtValidationFailureCodes.StatusListRejected"/>, with the cause as the inner exception.
    /// </exception>
    private static async ValueTask<StatusListToken> ReadAsync(
        JwtValidationContext context,
        TokenStatusRequirement requirement,
        string uri,
        ReadOnlyMemory<byte> answer,
        CancellationToken cancellationToken
    )
    {
        var reader = context.ServiceProvider.GetRequiredService<IJwtStatusListTokenReader>();

        try
        {
            var token = SecureEncoding.UTF8.GetString(answer.Span);
            return await reader
                .ReadAsync(
                    token,
                    uri,
                    requirement.StatusListTokenParameters,
                    requirement.MaxDecompressedSizeBytes,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is DecoderFallbackException or StatusListException)
        {
            throw new JwtValidationException(
                "The status list token could not be read, so the token's status was not checked.",
                exception
            )
            {
                FailureCode = JwtValidationFailureCodes.StatusListRejected,
            };
        }
    }

    /// <summary>
    /// Gets whether <paramref name="requirement"/> is pending and every other pending requirement is a
    /// <see cref="TokenStatusRequirement"/> or a <see cref="TokenReplayRequirement"/>, so the token has passed every
    /// other check.
    /// </summary>
    /// <param name="context">The context whose pending requirements are read.</param>
    /// <param name="requirement">The requirement being judged.</param>
    /// <returns>Whether only status and replay requirements, <paramref name="requirement"/> among them, are
    /// pending.</returns>
    private static bool IsOnlyStatusOrReplayPending(
        JwtValidationContext context,
        TokenStatusRequirement requirement
    )
    {
        var isPending = false;
        foreach (var pending in context.PendingRequirements)
        {
            if (pending is not (TokenStatusRequirement or TokenReplayRequirement))
                return false;

            isPending |= ReferenceEquals(pending, requirement);
        }

        return isPending;
    }

    /// <summary>
    /// Reads the <c>status.status_list</c> reference of a token (draft-ietf-oauth-status-list-21 §6.2).
    /// </summary>
    /// <param name="payload">The token's payload.</param>
    /// <param name="index">The <c>idx</c>, when the method returns <see langword="true"/>.</param>
    /// <param name="uri">The <c>uri</c>, when the method returns <see langword="true"/>.</param>
    /// <returns>Whether the payload holds a reference with a non-negative whole-number <c>idx</c> and a non-empty
    /// string <c>uri</c>.</returns>
    private static bool TryReadReference(JsonElement payload, out long index, out string uri)
    {
        index = 0;
        uri = string.Empty;

        if (
            !payload.TryGetProperty(JoseClaimNames.Payload.Status, out var status)
            || status.ValueKind != JsonValueKind.Object
            || !status.TryGetProperty(StatusListMemberNames.StatusList, out var reference)
            || reference.ValueKind != JsonValueKind.Object
        )
            return false;

        if (!reference.TryGetPropertyWholeInt64(StatusListMemberNames.Idx, out index) || index < 0)
            return false;

        if (
            !reference.TryGetProperty(StatusListMemberNames.Uri, out var uriElement)
            || uriElement.ValueKind != JsonValueKind.String
            || uriElement.GetString() is not { Length: > 0 } uriValue
        )
            return false;

        uri = uriValue;
        return true;
    }

    /// <inheritdoc />
    protected override async ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TokenStatusRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        // Judged after every other check: a token another handler refuses, or leaves pending, fetches no list.
        if (context.HasFailed || !IsOnlyStatusOrReplayPending(context, requirement))
            return;

        if (!TryReadReference(context.DecodedJwt.Payload, out var index, out var uri))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidStatusReference,
                "The token has no valid 'status.status_list' reference with an 'idx' and a 'uri'."
            );
            return;
        }

        var answer = await ResolveAsync(requirement, uri, cancellationToken).ConfigureAwait(false);
        var statusListToken = await ReadAsync(context, requirement, uri, answer, cancellationToken)
            .ConfigureAwait(false);

        byte status;
        try
        {
            status = statusListToken.StatusList.GetStatus(index);
        }
        catch (StatusListException exception)
        {
            context.Fail(JwtValidationFailureCodes.StatusIndexOutOfRange, exception.Message);
            return;
        }

        if (requirement.AcceptedStatuses.Contains(status))
        {
            context.Succeed(requirement);
            return;
        }

        var failureCode = status switch
        {
            TokenStatuses.Invalid => JwtValidationFailureCodes.TokenRevoked,
            TokenStatuses.Suspended => JwtValidationFailureCodes.TokenSuspended,
            _ => JwtValidationFailureCodes.TokenStatusRefused,
        };
        context.Fail(failureCode, $"The status of the token is 0x{status:X2}.");
    }
}
