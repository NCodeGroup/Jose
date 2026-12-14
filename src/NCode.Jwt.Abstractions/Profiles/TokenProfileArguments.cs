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
        if (audiences.Length == 0)
            throw new ArgumentException("No audience is given.", nameof(validAudiences));

        if (audiences.Any(string.IsNullOrEmpty))
            throw new ArgumentException("An audience is null or empty.", nameof(validAudiences));

        return audiences;
    }

    /// <summary>
    /// Checks that <paramref name="audience"/> holds an audience, none of them empty.
    /// </summary>
    /// <param name="audience">The audience of a token to issue.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="audience"/> is empty or holds a <see langword="null"/> or empty audience.
    /// </exception>
    public static void ThrowIfAnyAudienceIsEmpty(StringValues audience)
    {
        if (audience.Count == 0)
            throw new ArgumentException("No audience is given.", nameof(audience));

        foreach (var value in audience)
        {
            if (string.IsNullOrEmpty(value))
                throw new ArgumentException("An audience is null or empty.", nameof(audience));
        }
    }
}
