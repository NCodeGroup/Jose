// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.Json;
using System.Text.Unicode;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose.Json;

namespace NCode.Jose.DPoP.Http.Protocol;

// RFC 9449 §8 and §9 and RFC 6749 §5.2; see ADR-1633 decision 6 and ADR-1717.
/// <summary>
/// Provides the test of whether a response asks for a new nonce, in a challenge or in the body of an error.
/// </summary>
[PublicAPI]
public static class UseNonceChallenge
{
    /// <summary>
    /// The largest length of an error body that is read, in bytes.
    /// </summary>
    public const int MaxErrorBodySize = 64 * 1024;

    /// <summary>
    /// The media type of an error body, <c>application/json</c>.
    /// </summary>
    private const string JsonMediaType = "application/json";

    /// <summary>
    /// Determines whether a response asks for a new nonce: a <c>401</c> whose DPoP challenge holds the
    /// <c>use_dpop_nonce</c> error, or a <c>400</c> whose JSON body does. A body is buffered, so the caller can still
    /// read it.
    /// </summary>
    /// <param name="response">The response to test.</param>
    /// <param name="cancellationToken">The token to cancel the read of the body.</param>
    /// <returns><see langword="true"/> when the response asks for a new nonce.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="response"/> is <see langword="null"/>.</exception>
    /// <exception cref="HttpRequestException">The body has no stated length and is longer than the limit.</exception>
    public static ValueTask<bool> IsUseNonceAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(response);

        return IsInChallenge(response)
            ? ValueTask.FromResult(true)
            : IsInBodyAsync(response, cancellationToken);
    }

    /// <summary>
    /// Determines whether a response is a <c>401</c> whose DPoP challenge holds the <c>use_dpop_nonce</c> error.
    /// </summary>
    /// <param name="response">The response to test.</param>
    /// <returns><see langword="true"/> when a challenge of the response asks for a new nonce.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="response"/> is <see langword="null"/>.</exception>
    public static bool IsInChallenge(HttpResponseMessage response)
    {
        ArgumentNullException.ThrowIfNull(response);

        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return false;
        }

        foreach (var challenge in response.Headers.WwwAuthenticate)
        {
            if (
                string.Equals(
                    challenge.Scheme,
                    DPoPHttpNames.Scheme,
                    StringComparison.OrdinalIgnoreCase
                )
                && AuthParameters.HasValue(
                    challenge.Parameter,
                    DPoPHttpNames.ErrorName,
                    DPoPHttpNames.UseNonceError
                )
            )
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether a response is a <c>400</c> whose JSON body holds the <c>use_dpop_nonce</c> error. The body
    /// is buffered, so the caller can still read it.
    /// </summary>
    /// <param name="response">The response to test.</param>
    /// <param name="cancellationToken">The token to cancel the read of the body.</param>
    /// <returns><see langword="true"/> when the body of the response asks for a new nonce.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="response"/> is <see langword="null"/>.</exception>
    /// <exception cref="HttpRequestException">The body has no stated length and is longer than the limit.</exception>
    public static async ValueTask<bool> IsInBodyAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(response);

        if (response.StatusCode != HttpStatusCode.BadRequest)
        {
            return false;
        }

        var content = response.Content;
        if (
            !string.Equals(
                content.Headers.ContentType?.MediaType,
                JsonMediaType,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            return false;
        }

        if (content.Headers.ContentLength > MaxErrorBodySize)
        {
            return false;
        }

        await content
            .LoadIntoBufferAsync(MaxErrorBodySize, cancellationToken)
            .ConfigureAwait(false);

        var body = BufferFactory.CreatePooledStream(isSensitive: false);
        await using var bodyDisposal = body.ConfigureAwait(false);
        await content.CopyToAsync(body, cancellationToken).ConfigureAwait(false);
        return HasUseNonceError(body.WrittenSpan);
    }

    /// <summary>
    /// Determines whether a JSON body is an object whose <c>error</c> member is the string <c>use_dpop_nonce</c>.
    /// </summary>
    /// <param name="body">The body to test.</param>
    /// <returns><see langword="true"/> when the body holds the error.</returns>
    private static bool HasUseNonceError(ReadOnlySpan<byte> body)
    {
        // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, so a body that is not
        // valid UTF-8, or that escapes an unpaired surrogate, is refused before it is parsed.
        if (!Utf8.IsValid(body) || JsonElements.HasUnpairedSurrogateEscape(body))
        {
            return false;
        }

        JsonElement root;
        try
        {
            root = JsonElement.Parse(body);
        }
        catch (JsonException)
        {
            return false;
        }

        return root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty(DPoPHttpNames.ErrorName, out var error)
            && error.ValueKind == JsonValueKind.String
            && error.ValueEquals(DPoPHttpNames.UseNonceError);
    }
}
