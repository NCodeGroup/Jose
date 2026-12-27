// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Primitives;
using NCode.Jwt.AspNetCore;
using NCode.Jwt.AspNetCore.Authentication;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>bearer-token</c> target: the values of a request's <c>Authorization</c> header, one per line of the
/// input, read for the <c>Bearer</c> and the <c>DPoP</c> schemes.
/// </summary>
// See ADR-1692 decision 3 and ADR-1726: a read of the header returns a status and never throws.
internal static class BearerTokenTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "bearer-token";

    /// <summary>
    /// Reads the input's lines as the values of the <c>Authorization</c> header.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzServices.TryDecodeText(input, out var text))
            return;

        var values = new StringValues(text.Split('\n'));
        FuzzServices.Attempt(Name, () => Read(values), static _ => false);
    }

    /// <summary>
    /// Writes the seeds: a <c>Bearer</c> token, a <c>DPoP</c> token, two <c>Authorization</c> values and a
    /// <c>Basic</c> value.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        seeds.Write("bearer", "Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl");
        seeds.Write("dpop", "DPoP eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl");
        seeds.Write("two-values", "Bearer token-one\nBearer token-two==");
        seeds.Write("basic", "Basic dXNlcjpwYXNzd29yZA==");
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Reads the header values for the <c>Bearer</c> scheme and for the <c>DPoP</c> scheme.
    /// </summary>
    /// <param name="values">The values of the <c>Authorization</c> header.</param>
    private static void Read(StringValues values)
    {
        BearerTokenReader.Read(values, out _);
        BearerTokenReader.Read(values, DPoPAuthenticationDefaults.AuthenticationScheme, out _);
    }
}
