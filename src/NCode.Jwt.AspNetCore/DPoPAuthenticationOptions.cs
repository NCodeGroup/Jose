// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore;

// See ADR-1640 decision 2 and ADR-1686.

/// <summary>
/// Provides the options of the DPoP authentication scheme.
/// </summary>
/// <seealso href="/guides/authenticate-dpop-bound-tokens/"/>
[PublicAPI]
public sealed class DPoPAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// The message of the exception that a reader of the events throws when they are not a
    /// <see cref="DPoPAuthenticationEvents"/>.
    /// </summary>
    internal const string WrongEventsMessage =
        "The events of a DPoP authentication scheme are a DPoPAuthenticationEvents.";

    /// <summary>
    /// Initializes a new instance of the <see cref="DPoPAuthenticationOptions"/> class, whose events do nothing.
    /// </summary>
    public DPoPAuthenticationOptions() => Events = new DPoPAuthenticationEvents();

    /// <summary>
    /// Gets or sets the <see cref="DPoPAuthenticationEvents"/> the scheme raises.
    /// </summary>
    /// <exception cref="InvalidOperationException">The events were set, through the base type, to an object that is
    /// not a <see cref="DPoPAuthenticationEvents"/>.</exception>
    public new DPoPAuthenticationEvents Events
    {
        get =>
            base.Events as DPoPAuthenticationEvents
            ?? throw new InvalidOperationException(WrongEventsMessage);
        set => base.Events = value;
    }

    /// <summary>
    /// Gets or sets the parameters each access token is validated under. The host fails to start unless they state the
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
    /// Gets or sets the <c>alg</c> values a proof may use, which each challenge lists as <c>algs</c> in this order.
    /// The host must state at least one, and fails to start unless each is a registered signature algorithm that
    /// accepts only asymmetric keys, such as <c>ES256</c>, with a failure that lists the registered ones: there is no
    /// default. The collection is copied when it is set.
    /// </summary>
    public IReadOnlyCollection<string>? ProofAlgorithms
    {
        get;
        set => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets or sets how far the <c>iat</c> of a proof may lie from now, and how long the replay entry of a proof is
    /// kept. The host fails to start unless it is more than zero and at most 1 hour. The default is 5 minutes.
    /// </summary>
    public TimeSpan ProofLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets whether a request must carry a nonce the host issued. The default is <see langword="false"/>.
    /// </summary>
    public bool RequireNonce { get; set; }

    /// <summary>
    /// Gets or sets whether the ticket keeps a validated token as <c>access_token</c>, which
    /// <c>GetTokenAsync</c> reads. The default is <see langword="false"/>.
    /// </summary>
    public bool SaveToken { get; set; }
}
