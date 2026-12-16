// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Exceptions;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>jose</c> target: a JWS or JWE in the compact or JSON serialization, parsed and decoded with the fuzz
/// key.
/// </summary>
// See ADR-1692 decision 3: a JOSE message that fails throws an exception derived from JoseException.
internal static class JoseTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "jose";

    /// <summary>
    /// The payload of every seed.
    /// </summary>
    private const string Payload = """{"iss":"https://issuer.example","sub":"alice","n":1}""";

    /// <summary>
    /// Parses the input as a JOSE message and decodes it with the fuzz key.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzServices.TryDecodeText(input, out var text))
            return;

        var serializer = FuzzServices.Get<IJoseSerializer>();
        FuzzServices.Attempt(
            Name,
            () =>
            {
                var token = serializer.Parse(text);
                FuzzServices.Wait(ct => serializer.DecodeAsync(token, FuzzServices.Key, ct));
            },
            static exception => exception is JoseException
        );
    }

    /// <summary>
    /// Writes the seeds: a JWS and a JWE in each serialization.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when the seeds are written.</returns>
    /// <exception cref="InvalidOperationException">An algorithm of the seeds is not registered.</exception>
    public static async ValueTask WriteSeedsAsync(
        SeedWriter seeds,
        CancellationToken cancellationToken
    )
    {
        var serializer = FuzzServices.Get<IJoseSerializer>();
        var algorithms = FuzzServices.Get<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetKeyManagementAlgorithm("A256KW", out var a256Kw)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
        )
            throw new InvalidOperationException("A256KW or A256GCM is not registered.");

        JoseSerializationFormat[] formats =
        [
            JoseSerializationFormat.Compact,
            JoseSerializationFormat.Flattened,
            JoseSerializationFormat.General,
        ];
        foreach (var format in formats)
        {
            var jws = await serializer
                .CreateEncoder(new JoseSigningOptions(FuzzServices.Hs256) { Format = format })
                .EncodeAsync(Payload, cancellationToken);
            seeds.Write($"jws-{format}", jws);

            var jwe = await serializer
                .CreateEncoder(
                    new JoseEncryptionOptions(
                        new JoseEncryptionCredentials(FuzzServices.Key, a256Kw, a256Gcm)
                    )
                    {
                        Format = format,
                    }
                )
                .EncodeAsync(Payload, cancellationToken);
            seeds.Write($"jwe-{format}", jwe);
        }
    }
}
