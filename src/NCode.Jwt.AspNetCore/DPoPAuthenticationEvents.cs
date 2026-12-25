// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.AspNetCore;

// See ADR-1640 decision 8.

/// <summary>
/// Provides the events of the DPoP authentication scheme. There is one object per scheme, set as
/// <see cref="DPoPAuthenticationOptions.Events"/> or through <c>EventsType</c>. A host type may derive from it, and each
/// event does nothing until it is set.
/// </summary>
/// <seealso href="/guides/authenticate-dpop-bound-tokens/"/>
[PublicAPI]
public class DPoPAuthenticationEvents
{
    /// <summary>
    /// Gets or sets the event that runs once the access token and its proof are accepted and the principal is made.
    /// </summary>
    public Func<
        DPoPTokenValidatedContext,
        CancellationToken,
        ValueTask
    > OnTokenValidated { get; set; } = static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs once the access token or its proof is refused.
    /// </summary>
    public Func<
        DPoPAuthenticationFailedContext,
        CancellationToken,
        ValueTask
    > OnAuthenticationFailed { get; set; } = static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs before the scheme writes its challenge.
    /// </summary>
    public Func<DPoPChallengeContext, CancellationToken, ValueTask> OnChallenge { get; set; } =
        static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs before the scheme answers 403.
    /// </summary>
    public Func<DPoPForbiddenContext, CancellationToken, ValueTask> OnForbidden { get; set; } =
        static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Raises <see cref="OnTokenValidated"/>, which runs once the access token and its proof are accepted.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask TokenValidatedAsync(
        DPoPTokenValidatedContext context,
        CancellationToken cancellationToken
    ) => OnTokenValidated(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnAuthenticationFailed"/>, which runs once the access token or its proof is refused.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask AuthenticationFailedAsync(
        DPoPAuthenticationFailedContext context,
        CancellationToken cancellationToken
    ) => OnAuthenticationFailed(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnChallenge"/>, which runs before the scheme writes its challenge.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask ChallengeAsync(
        DPoPChallengeContext context,
        CancellationToken cancellationToken
    ) => OnChallenge(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnForbidden"/>, which runs before the scheme answers 403.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask ForbiddenAsync(
        DPoPForbiddenContext context,
        CancellationToken cancellationToken
    ) => OnForbidden(context, cancellationToken);
}
