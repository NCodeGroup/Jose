// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Checks the arguments that every token profile's validation method and builder take, the issuers and audiences that
/// <c>ValidateIssuer</c> and <c>ValidateAudience</c> take, and the lifetime options that <c>ValidateTokenLifeTime</c>
/// and <c>ValidateStatusListToken</c> take.
/// </summary>
// See ADR-1643 decision 2 and ADR-1671 decision 2.
internal static class TokenProfileArguments
{
    /// <summary>
    /// The message of the exception thrown when no audience is given.
    /// </summary>
    private const string NoAudienceMessage = "No audience is given.";

    /// <summary>
    /// The message of the exception thrown when an audience is <see langword="null"/> or empty.
    /// </summary>
    private const string EmptyAudienceMessage = "An audience is null or empty.";

    /// <summary>
    /// The message of the exception thrown when no issuer is given.
    /// </summary>
    private const string NoIssuerMessage = "No issuer is given.";

    /// <summary>
    /// The message of the exception thrown when an issuer is <see langword="null"/> or empty.
    /// </summary>
    private const string EmptyIssuerMessage = "An issuer is null or empty.";

    /// <summary>
    /// The message of the exception thrown when a maximum lifetime is zero or less.
    /// </summary>
    private const string NonPositiveMaxLifetimeMessage = "The maximum lifetime must be positive.";

    /// <summary>
    /// Creates the lifetime options, applies <paramref name="configureOptions"/> to them, and builds the
    /// <see cref="TokenLifetimeRequirement"/> they state, refusing a maximum lifetime of zero or less.
    /// </summary>
    /// <param name="configureOptions">The callback that configures the lifetime options.</param>
    /// <param name="paramName">The name of the callback's parameter, which the exception names.</param>
    /// <param name="clockSkew">The clock skew the requirement allows.</param>
    /// <returns>The requirement the options state.</returns>
    /// <exception cref="ArgumentException">The options set a <see cref="ValidateTokenLifeTimeOptions.MaxLifetime"/>
    /// of zero or less.</exception>
    public static TokenLifetimeRequirement CreateLifetimeRequirement(
        Action<ValidateTokenLifeTimeOptions> configureOptions,
        string paramName,
        TimeSpan clockSkew
    )
    {
        var options = new ValidateTokenLifeTimeOptions();
        configureOptions(options);

        if (options.MaxLifetime <= TimeSpan.Zero)
            throw new ArgumentException(NonPositiveMaxLifetimeMessage, paramName);

        return new TokenLifetimeRequirement(options.RequireExpirationTime, clockSkew)
        {
            MaxLifetime = options.MaxLifetime,
            RequireNotBefore = options.RequireNotBefore,
            RequireIssuedAt = options.RequireIssuedAt,
        };
    }

    /// <summary>
    /// Throws when <paramref name="parameters"/> states no signature algorithm.
    /// </summary>
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> a profile adds its requirements to.</param>
    /// <exception cref="ArgumentException">
    /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> is <see langword="null"/> or empty.
    /// </exception>
    public static void ThrowIfNoSignatureAlgorithms(JwtValidationParameters parameters)
    {
        if (parameters.ValidSignatureAlgorithms is { Count: > 0 })
            return;

        throw new ArgumentException(
            "State the signature algorithms in ValidSignatureAlgorithms before adding a token profile.",
            nameof(parameters)
        );
    }

    /// <summary>
    /// Copies <paramref name="validAudiences"/> into an array and checks that it holds an audience, none of them
    /// <see langword="null"/> or empty.
    /// </summary>
    /// <param name="validAudiences">The audiences, the identifiers of the resource server.</param>
    /// <returns>The audiences as an array.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="validAudiences"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="validAudiences"/> is empty or holds a <see langword="null"/> or empty audience.
    /// </exception>
    public static string[] GetAudiences(IEnumerable<string> validAudiences)
    {
        ArgumentNullException.ThrowIfNull(validAudiences);

        string[] audiences = [.. validAudiences];
        ThrowIfNoneOrAnyEmpty(
            audiences,
            nameof(validAudiences),
            NoAudienceMessage,
            EmptyAudienceMessage
        );

        return audiences;
    }

    /// <summary>
    /// Copies <paramref name="validIssuers"/> into an array and checks that it holds an issuer, none of them
    /// <see langword="null"/> or empty.
    /// </summary>
    /// <param name="validIssuers">The issuers, the identifiers of the parties that issue the token.</param>
    /// <returns>The issuers as an array.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="validIssuers"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="validIssuers"/> is empty or holds a <see langword="null"/> or empty issuer.
    /// </exception>
    public static string[] GetIssuers(IEnumerable<string> validIssuers)
    {
        ArgumentNullException.ThrowIfNull(validIssuers);

        string[] issuers = [.. validIssuers];
        ThrowIfNoneOrAnyEmpty(issuers, nameof(validIssuers), NoIssuerMessage, EmptyIssuerMessage);

        return issuers;
    }

    /// <summary>
    /// Checks that <paramref name="audiences"/> holds an audience, none of them empty.
    /// </summary>
    /// <param name="audiences">The audiences of a token to issue.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="audiences"/> is empty or holds a <see langword="null"/> or empty audience.
    /// </exception>
    public static void ThrowIfAnyAudienceIsEmpty(IReadOnlyList<string> audiences)
    {
        ArgumentNullException.ThrowIfNull(audiences);
        ThrowIfNoneOrAnyEmpty(
            audiences,
            nameof(audiences),
            NoAudienceMessage,
            EmptyAudienceMessage
        );
    }

    /// <summary>
    /// Determines whether <paramref name="values"/> holds a <see langword="null"/> or empty value.
    /// </summary>
    /// <param name="values">The values of a collection option, such as the trusted audiences.</param>
    /// <returns><see langword="true"/> when a value is <see langword="null"/> or empty; otherwise,
    /// <see langword="false"/>.</returns>
    public static bool ContainsNullOrEmpty(IReadOnlyCollection<string> values)
    {
        foreach (var value in values)
        {
            if (string.IsNullOrEmpty(value))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Checks that <paramref name="values"/> holds a value, none of them <see langword="null"/> or empty.
    /// </summary>
    /// <param name="values">The values to check, audiences or issuers.</param>
    /// <param name="paramName">The name of the parameter that holds them, which the exception names.</param>
    /// <param name="noneMessage">The message of the exception thrown when <paramref name="values"/> is empty.</param>
    /// <param name="emptyMessage">The message of the exception thrown when a value is <see langword="null"/> or
    /// empty.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="values"/> is empty or holds a <see langword="null"/> or empty value.
    /// </exception>
    private static void ThrowIfNoneOrAnyEmpty(
        IReadOnlyList<string?> values,
        string paramName,
        string noneMessage,
        string emptyMessage
    )
    {
        if (values.Count == 0)
            throw new ArgumentException(noneMessage, paramName);

        foreach (var value in values)
        {
            if (string.IsNullOrEmpty(value))
                throw new ArgumentException(emptyMessage, paramName);
        }
    }
}
