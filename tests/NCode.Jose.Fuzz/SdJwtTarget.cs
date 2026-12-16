// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.SdJwt;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>sd-jwt</c> target: an SD-JWT or a presentation in the combined format, read by the holder with its
/// disclosures resolved, and verified.
/// </summary>
// See ADR-1692 decision 3: the holder refuses an SD-JWT with an SdJwtException, and the verifier returns a result.
internal static class SdJwtTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "sd-jwt";

    /// <summary>
    /// The issuer that the verification requires, and that the seeds name.
    /// </summary>
    private const string Issuer = "https://issuer.example";

    /// <summary>
    /// Gets the parameters that verify an SD-JWT with the fuzz P-256 key and the issuer.
    /// </summary>
    private static SdJwtVerificationParameters Parameters { get; } =
        new()
        {
            IssuerJwtParameters = new JwtValidationParameters
            {
                ValidSignatureAlgorithms = ["ES256"],
            }
                .UseValidationKeys([FuzzServices.EcKey])
                .ValidateIssuer(Issuer),
        };

    /// <summary>
    /// Reads the input as an SD-JWT with the holder, resolving its disclosures, and verifies it.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzServices.TryDecodeText(input, out var text))
            return;

        var holder = FuzzServices.Get<ISdJwtHolder>();
        FuzzServices.Attempt(
            Name,
            () => holder.ResolveDisclosures(holder.Parse(text)),
            static exception => exception is SdJwtException
        );

        var verifier = FuzzServices.Get<ISdJwtVerifier>();
        FuzzServices.Attempt(
            Name,
            () => FuzzServices.Wait(ct => verifier.VerifyAsync(text, Parameters, ct)),
            static _ => false
        );
    }

    /// <summary>
    /// Writes the seeds: an SD-JWT, a presentation of it that discloses one claim, and the disclosures of the published
    /// examples of RFC 9901 on the SD-JWT's issuer-signed JWT.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when the seeds are written.</returns>
    /// <exception cref="InvalidOperationException">The ES256 algorithm is not registered.</exception>
    public static async ValueTask WriteSeedsAsync(
        SeedWriter seeds,
        CancellationToken cancellationToken
    )
    {
        var algorithms = FuzzServices.Get<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            throw new InvalidOperationException("ES256 is not registered.");

        var issuer = FuzzServices.Get<ISdJwtIssuer>();
        var sdJwt = await issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(FuzzServices.EcKey, es256),
                Claims = JsonElement.Parse(
                    $$"""{"iss":"{{Issuer}}","name":"Alice","address":{"country":"DE"},"n":["D","F"]}"""
                ),
                DisclosablePaths = ["/name", "/address/country", "/n/1"],
            },
            cancellationToken
        );
        seeds.Write("issued", sdJwt.ToString());

        var holder = FuzzServices.Get<ISdJwtHolder>();
        var presented = await holder.CreatePresentationAsync(
            new SdJwtPresentationParameters { SdJwt = sdJwt, Disclosures = [sdJwt.Disclosures[0]] },
            cancellationToken
        );
        seeds.Write("presented", presented);

        var vectors = await TestVectors.ReadAsync("SpecVectors.cs", cancellationToken);
        foreach (var (name, value) in vectors)
        {
            if (name.EndsWith("Disclosure", StringComparison.Ordinal))
                seeds.Write(name, $"{sdJwt.IssuerSignedJwt}~{value}~");
        }
    }
}
