// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the events of the JWT bearer authentication scheme. There is one object per scheme, set as
/// <see cref="JwtAuthenticationOptions.Events"/> or through <c>EventsType</c>. A host type may derive from it, and each
/// event does nothing until it is set.
/// </summary>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public class JwtAuthenticationEvents
{
    /// <summary>
    /// Gets or sets the event that runs before the scheme reads the <c>Authorization</c> header.
    /// </summary>
    public Func<
        JwtMessageReceivedContext,
        CancellationToken,
        ValueTask
    > OnMessageReceived { get; set; } = static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs once the validator accepted the token and the principal is made.
    /// </summary>
    public Func<
        JwtTokenValidatedContext,
        CancellationToken,
        ValueTask
    > OnTokenValidated { get; set; } = static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs once the validator refused the token.
    /// </summary>
    public Func<
        JwtAuthenticationFailedContext,
        CancellationToken,
        ValueTask
    > OnAuthenticationFailed { get; set; } = static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs before the scheme writes its challenge.
    /// </summary>
    public Func<JwtChallengeContext, CancellationToken, ValueTask> OnChallenge { get; set; } =
        static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Gets or sets the event that runs before the scheme answers 403.
    /// </summary>
    public Func<JwtForbiddenContext, CancellationToken, ValueTask> OnForbidden { get; set; } =
        static (_, _) => ValueTask.CompletedTask;

    /// <summary>
    /// Raises <see cref="OnMessageReceived"/>, which runs before the scheme reads the <c>Authorization</c> header.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask MessageReceivedAsync(
        JwtMessageReceivedContext context,
        CancellationToken cancellationToken
    ) => OnMessageReceived(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnTokenValidated"/>, which runs once the validator accepted the token.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask TokenValidatedAsync(
        JwtTokenValidatedContext context,
        CancellationToken cancellationToken
    ) => OnTokenValidated(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnAuthenticationFailed"/>, which runs once the validator refused the token.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask AuthenticationFailedAsync(
        JwtAuthenticationFailedContext context,
        CancellationToken cancellationToken
    ) => OnAuthenticationFailed(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnChallenge"/>, which runs before the scheme writes its challenge.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask ChallengeAsync(
        JwtChallengeContext context,
        CancellationToken cancellationToken
    ) => OnChallenge(context, cancellationToken);

    /// <summary>
    /// Raises <see cref="OnForbidden"/>, which runs before the scheme answers 403.
    /// </summary>
    /// <param name="context">The context of the event.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    public virtual ValueTask ForbiddenAsync(
        JwtForbiddenContext context,
        CancellationToken cancellationToken
    ) => OnForbidden(context, cancellationToken);
}
