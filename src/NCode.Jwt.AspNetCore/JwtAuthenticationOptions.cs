// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the options of the JWT bearer authentication scheme.
/// </summary>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public sealed class JwtAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// The message of the exception that a reader of the events throws when they are not a
    /// <see cref="JwtAuthenticationEvents"/>.
    /// </summary>
    internal const string WrongEventsMessage =
        "The events of a JWT authentication scheme are a JwtAuthenticationEvents.";

    /// <summary>
    /// Initializes a new instance of the <see cref="JwtAuthenticationOptions"/> class, whose events do nothing.
    /// </summary>
    public JwtAuthenticationOptions() => Events = new JwtAuthenticationEvents();

    /// <summary>
    /// Gets or sets the <see cref="JwtAuthenticationEvents"/> the scheme raises.
    /// </summary>
    /// <exception cref="InvalidOperationException">The events were set, through the base type, to an object that is
    /// not a <see cref="JwtAuthenticationEvents"/>.</exception>
    public new JwtAuthenticationEvents Events
    {
        get =>
            base.Events as JwtAuthenticationEvents
            ?? throw new InvalidOperationException(WrongEventsMessage);
        set => base.Events = value;
    }

    /// <summary>
    /// Gets or sets the parameters each bearer token is validated under. The host fails to start unless they state the
    /// signature algorithms, the issuer, the audience and a token lifetime that requires an expiration time, or when
    /// they hold a negative clock skew or maximum age, a maximum lifetime of zero or less, or an algorithm name that is
    /// null, empty or not registered for its list's kind.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public JwtValidationParameters ValidationParameters
    {
        get;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value;
        }
    } = new();

    /// <summary>
    /// Gets or sets whether the ticket keeps a validated token as <c>access_token</c>, which
    /// <c>GetTokenAsync</c> reads. The default is <see langword="false"/>.
    /// </summary>
    public bool SaveToken { get; set; }
}
