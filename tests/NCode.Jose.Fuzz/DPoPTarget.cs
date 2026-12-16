// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>dpop</c> target: a DPoP proof, validated against a fixed request.
/// </summary>
// See ADR-1692 decision 3: a check of a proof returns its verdict and never throws for a proof that fails.
internal static class DPoPTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "dpop";

    /// <summary>
    /// The HTTP method of the request that the validation requires, and that the seeds name.
    /// </summary>
    private const string HttpMethod = "POST";

    /// <summary>
    /// The HTTP URI of the request that the validation requires, and that the seeds name.
    /// </summary>
    private const string HttpUri = "https://server.example/token";

    /// <summary>
    /// Gets the parameters that validate a proof against the fixed request, with a lifetime long enough for a run's
    /// seeds.
    /// </summary>
    private static DPoPProofValidationParameters Parameters { get; } =
        new()
        {
            HttpMethod = HttpMethod,
            HttpUri = HttpUri,
            AllowedAlgorithms = ["ES256", "PS256", "RS256"],
            Lifetime = TimeSpan.FromDays(1),
        };

    /// <summary>
    /// Validates the input as a DPoP proof against the fixed request.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzServices.TryDecodeText(input, out var text))
            return;

        var proofService = FuzzServices.Get<IDPoPProofService>();
        FuzzServices.Attempt(
            Name,
            () => proofService.TryValidateProof(text, Parameters, out _, out _),
            static _ => false
        );
    }

    /// <summary>
    /// Writes the seeds: a proof signed with a P-256 key, and a proof signed with an RSA key that carries an access
    /// token and a nonce.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when the seeds are written.</returns>
    /// <exception cref="InvalidOperationException">The ES256 or PS256 algorithm is not registered.</exception>
    public static async ValueTask WriteSeedsAsync(
        SeedWriter seeds,
        CancellationToken cancellationToken
    )
    {
        var algorithms = FuzzServices.Get<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm("ES256", out var es256)
            || !algorithms.TryGetSignatureAlgorithm("PS256", out var ps256)
        )
            throw new InvalidOperationException("ES256 or PS256 is not registered.");

        var factory = FuzzServices.Get<ISecretKeyFactory>();
        var proofService = FuzzServices.Get<IDPoPProofService>();

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecKey = factory.CreateEcc(new KeyMetadata { KeyId = "ec" }, ecdsa);
        var es256Proof = await proofService.CreateProofAsync(
            new DPoPProofCreationOptions
            {
                SigningCredentials = new JoseSigningCredentials(ecKey, es256),
                HttpMethod = HttpMethod,
                HttpUri = HttpUri,
            },
            cancellationToken
        );
        seeds.Write("es256", es256Proof);

        using var rsa = RSA.Create(2048);
        var rsaKey = factory.CreateRsa(new KeyMetadata { KeyId = "rsa" }, rsa);
        var ps256Proof = await proofService.CreateProofAsync(
            new DPoPProofCreationOptions
            {
                SigningCredentials = new JoseSigningCredentials(rsaKey, ps256),
                HttpMethod = HttpMethod,
                HttpUri = HttpUri,
                AccessToken = "access-token",
                Nonce = "nonce-1",
            },
            cancellationToken
        );
        seeds.Write("ps256", ps256Proof);
    }
}
