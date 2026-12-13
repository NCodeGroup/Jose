// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.AspNetCore.Http;
using NCode.Jose.Discovery;

namespace NCode.Jwt.AspNetCore.Authentication;

// See ADR-1619 decision 6, ADR-1624 decision 4 and ADR-1626 decision 3.
/// <summary>
/// Recognizes a failure that an outage of the key source caused, and writes the problem details body that answers it.
/// </summary>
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
    /// Writes the problem details body of an outage, whose <c>title</c> is <c>Service Unavailable</c>, whose
    /// <c>status</c> is 503 and whose <c>code</c> is the failure code, with the media type
    /// <c>application/problem+json</c>.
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
