// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using NCode.Jose.Discovery;
using NCode.Jose.DPoP;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Authentication;

/// <summary>
/// Recognizes a failure that an outage of the key source, the replay cache, the nonce service or a status list caused,
/// writes the problem details body that answers it, and recognizes a response that already answers one.
/// </summary>
// See ADR-1619 decision 6, ADR-1624 decision 4, ADR-1626 decision 3, ADR-1630 decision 6, ADR-1661 decision 4 and
// ADR-1663.
internal static class KeySourceOutage
{
    /// <summary>
    /// The media type of a problem details body.
    /// </summary>
    public const string ProblemContentType = "application/problem+json";

    /// <summary>
    /// Determines whether a failure, or an inner exception of it at any depth, is a <see cref="DiscoveryException"/>.
    /// </summary>
    /// <param name="failure">The failure to inspect, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when an outage of the key source caused the failure.</returns>
    public static bool IsCause(Exception? failure)
    {
        var exception = failure;
        while (exception is not null)
        {
            if (exception is DiscoveryException)
                return true;

            exception = exception.InnerException;
        }

        return false;
    }

    /// <summary>
    /// Determines whether a failure code or an exception names an outage of the key source, the replay cache, the
    /// nonce service or a status list.
    /// </summary>
    /// <param name="failureCode">The failure code of a validation, or <see langword="null"/>.</param>
    /// <param name="failure">The exception of a validation, or <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the exception is a <see cref="DiscoveryException"/> at any depth, or the code is
    /// <c>replay_cache_unavailable</c>, <c>nonce_service_unavailable</c> or <c>status_list_unavailable</c>.
    /// </returns>
    public static bool IsOutage(string? failureCode, Exception? failure) =>
        IsCause(failure)
        || string.Equals(
            failureCode,
            DPoPValidationFailureCodes.ReplayCacheUnavailable,
            StringComparison.Ordinal
        )
        || string.Equals(
            failureCode,
            DPoPValidationFailureCodes.NonceServiceUnavailable,
            StringComparison.Ordinal
        )
        || string.Equals(
            failureCode,
            JwtValidationFailureCodes.StatusListUnavailable,
            StringComparison.Ordinal
        );

    /// <summary>
    /// Determines whether a response already answers an outage, as the challenge of another scheme of the request does:
    /// its status is 503, so a challenge that follows it writes nothing.
    /// </summary>
    /// <param name="response">The response to inspect.</param>
    /// <returns><see langword="true"/> when the status of the response is 503.</returns>
    public static bool IsAnswered(HttpResponse response) =>
        response.StatusCode == StatusCodes.Status503ServiceUnavailable;

    /// <summary>
    /// Writes the problem details body of an outage, whose <c>title</c> is <c>Service Unavailable</c>, whose
    /// <c>status</c> is 503 and whose <c>code</c> is the failure code, with the media type
    /// <c>application/problem+json</c>, and removes any <c>WWW-Authenticate</c> challenge another scheme wrote before
    /// it.
    /// </summary>
    /// <param name="response">The response to write to.</param>
    /// <param name="code">The failure code of the outage.</param>
    /// <param name="cancellationToken">The token that cancels the write.</param>
    /// <returns>A task that completes once the body is written.</returns>
    public static async ValueTask WriteProblemAsync(
        HttpResponse response,
        string code,
        CancellationToken cancellationToken
    )
    {
        response.Headers.Remove(HeaderNames.WWWAuthenticate);
        response.ContentType = ProblemContentType;
        using (var writer = new Utf8JsonWriter(response.BodyWriter))
        {
            writer.WriteStartObject();
            writer.WriteString("title", "Service Unavailable");
            writer.WriteNumber("status", StatusCodes.Status503ServiceUnavailable);
            writer.WriteString("code", code);
            writer.WriteEndObject();
        }

        await response.BodyWriter.FlushAsync(cancellationToken);
    }
}
