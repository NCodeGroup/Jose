// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

namespace NCode.Jwt.AspNetCore.Logging;

// See ADR-1624 decision 8.
/// <summary>
/// Holds the source-generated log messages of the package.
/// </summary>
internal static partial class Log
{
    /// <summary>
    /// Logs that the validator refused a bearer token, naming the failure code and never the token.
    /// </summary>
    /// <param name="logger">The logger to write to.</param>
    /// <param name="scheme">The name of the authentication scheme.</param>
    /// <param name="failureCode">The machine-readable code of the reason the token was refused.</param>
    /// <param name="exception">The exception that explains the refusal.</param>
    [LoggerMessage(
        EventId = EventIds.BearerTokenRefused,
        Level = LogLevel.Information,
        Message = "The {Scheme} scheme refused a bearer token: {FailureCode}."
    )]
    public static partial void BearerTokenRefused(
        this ILogger logger,
        string scheme,
        string failureCode,
        Exception exception
    );

    /// <summary>
    /// Logs that the <c>Authorization</c> header is not a well-formed bearer credential.
    /// </summary>
    /// <param name="logger">The logger to write to.</param>
    /// <param name="scheme">The name of the authentication scheme.</param>
    [LoggerMessage(
        EventId = EventIds.AuthorizationHeaderMalformed,
        Level = LogLevel.Information,
        Message = "The {Scheme} scheme refused a malformed Authorization header."
    )]
    public static partial void AuthorizationHeaderMalformed(this ILogger logger, string scheme);
}
