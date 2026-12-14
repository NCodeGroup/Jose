// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Primitives;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Checks the arguments that every token profile's validation method and builder take.
/// </summary>
// See ADR-1643 decision 2.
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
        ThrowIfNoneOrAnyEmpty(audiences, nameof(validAudiences));

        return audiences;
    }

    /// <summary>
    /// Checks that <paramref name="audience"/> holds an audience, none of them empty.
    /// </summary>
    /// <param name="audience">The audience of a token to issue.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="audience"/> is empty or holds a <see langword="null"/> or empty audience.
    /// </exception>
    public static void ThrowIfAnyAudienceIsEmpty(StringValues audience) =>
        ThrowIfNoneOrAnyEmpty(audience, nameof(audience));

    /// <summary>
    /// Checks that <paramref name="audiences"/> holds an audience, none of them <see langword="null"/> or empty.
    /// </summary>
    /// <param name="audiences">The audiences to check.</param>
    /// <param name="paramName">The name of the parameter that holds them, which the exception names.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="audiences"/> is empty or holds a <see langword="null"/> or empty audience.
    /// </exception>
    private static void ThrowIfNoneOrAnyEmpty(IReadOnlyList<string?> audiences, string paramName)
    {
        if (audiences.Count == 0)
            throw new ArgumentException(NoAudienceMessage, paramName);

        foreach (var audience in audiences)
        {
            if (string.IsNullOrEmpty(audience))
                throw new ArgumentException(EmptyAudienceMessage, paramName);
        }
    }
}
