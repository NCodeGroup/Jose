// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Net.Mime;
using NCode.Jose.DPoP.Http.Protocol;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>dpop-http</c> target: a response a DPoP client reads, its first line the value of the
/// <c>WWW-Authenticate</c> and <c>DPoP-Nonce</c> headers of a <c>401</c>, and the rest the JSON body of a <c>400</c>.
/// </summary>
// See ADR-1692 decision 3 and ADR-1725: a test of a response returns its verdict and never throws for one that fails.
internal static class DPoPHttpTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "dpop-http";

    /// <summary>
    /// The name of the header a challenge carries, which no package this project references declares a constant for.
    /// </summary>
    private const string WwwAuthenticateHeader = "WWW-Authenticate";

    /// <summary>
    /// Reads the input's first line as the headers of a <c>401</c>, and the rest as the body of a <c>400</c>.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        var newline = input.IndexOf((byte)'\n');
        var headerBytes = newline < 0 ? input : input[..newline];
        var body = newline < 0 ? [] : input[(newline + 1)..].ToArray();

        // A header value from the wire holds no control character but a tab, which the HTTP client refuses there.
        if (
            FuzzServices.TryDecodeText(headerBytes, out var header)
            && !header.Any(character => char.IsControl(character) && character != '\t')
        )
            FuzzServices.Attempt(Name, () => ReadHeaders(header), static _ => false);

        FuzzServices.Attempt(Name, () => ReadBody(body), static _ => false);
    }

    /// <summary>
    /// Writes the seeds: a challenge that asks for a nonce with its error body, one that names algorithms with another
    /// error, and a bare nonce value with an empty JSON body.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        seeds.Write(
            "use-nonce",
            "DPoP error=\"use_dpop_nonce\", error_description=\"Resource server requires nonce in DPoP proof\"\n"
                + """{"error":"use_dpop_nonce","error_description":"Authorization server requires nonce in DPoP proof"}"""
        );
        seeds.Write(
            "algs",
            "DPoP algs=\"ES256 PS256\", error=\"invalid_dpop_proof\"\n"
                + """{"error":"invalid_dpop_proof"}"""
        );
        seeds.Write("nonce", "eyJ7S_zG.eyJH0-Z.HX4w-7v\n{}");
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Tests a <c>401</c> whose <c>WWW-Authenticate</c> and <c>DPoP-Nonce</c> headers hold a value.
    /// </summary>
    /// <param name="value">The value of both headers.</param>
    private static void ReadHeaders(string value)
    {
        using var response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
        response.Headers.TryAddWithoutValidation(WwwAuthenticateHeader, value);
        response.Headers.TryAddWithoutValidation(DPoPHttpNames.NonceHeader, value);
        UseNonceChallenge.IsInChallenge(response);
        DPoPNonceHeader.TryRead(response, out _);
    }

    /// <summary>
    /// Tests a <c>400</c> whose JSON body holds the bytes.
    /// </summary>
    /// <param name="body">The bytes of the body.</param>
    private static void ReadBody(byte[] body)
    {
        using var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue(MediaTypeNames.Application.Json);
        using var response = new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = content,
        };
        FuzzServices.Wait(ct => UseNonceChallenge.IsInBodyAsync(response, ct));
    }
}
