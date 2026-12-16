// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>cwt</c> target: a CWT claims set, authenticated with the fuzz key as the content of a
/// <c>COSE_Mac0</c> and validated.
/// </summary>
// See ADR-1692 decision 3: a check of a token returns a result and never throws for a token that fails.
internal static class CwtTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "cwt";

    /// <summary>
    /// Gets the credentials that authenticate the input as the content of a <c>COSE_Mac0</c> with the fuzz key.
    /// </summary>
    private static CoseCredentials Credentials { get; } =
        new(FuzzServices.Key, CoseAlgorithms.HmacSha256);

    /// <summary>
    /// Gets the parameters that validate a token with the fuzz key, the issuer and audience of RFC 8392 Appendix A.
    /// </summary>
    private static CwtValidationParameters Parameters { get; } =
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidationKeys = [FuzzServices.Key],
            ValidIssuers = ["coap://as.example.com"],
            ValidAudiences = ["coap://light.example.com"],
        };

    /// <summary>
    /// Authenticates the input as the content of a <c>COSE_Mac0</c> and validates the token.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        var serializer = FuzzServices.Get<ICoseSerializer>();
        ReadOnlyMemory<byte> token = serializer.EncodeMac0(
            input,
            Credentials,
            new CoseEncodingParameters()
        );
        var validator = FuzzServices.Get<ICwtValidator>();
        FuzzServices.Attempt(
            Name,
            () => FuzzServices.Wait(ct => validator.ValidateAsync(token, Parameters, ct)),
            static _ => false
        );
    }

    /// <summary>
    /// Writes the seed: the claims set of RFC 8392 Appendix A.1.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when the seed is written.</returns>
    public static async ValueTask WriteSeedsAsync(
        SeedWriter seeds,
        CancellationToken cancellationToken
    )
    {
        var vectors = await TestVectors.ReadAsync("CoseVectors.cs", cancellationToken);
        seeds.Write("ClaimsA1", TestVectors.DecodeHex(vectors["ClaimsA1"]));
    }
}
