// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets.Keys;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>jose-asym</c> target: a JWS or JWE in the compact or JSON serialization, decoded with each of the
/// harness's asymmetric keys, so the verification of <c>ES256</c> and <c>EdDSA</c> signatures and the <c>ECDH-ES</c>
/// agreement with the <c>epk</c> of a header, on P-256 and on X25519, read the input.
/// </summary>
// See ADR-1692 decision 3 and ADR-1725: a JOSE message that fails throws an exception derived from JoseException.
internal static class JoseAsymTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "jose-asym";

    /// <summary>
    /// The payload of every seed.
    /// </summary>
    private const string Payload = """{"iss":"https://issuer.example","sub":"alice","n":1}""";

    /// <summary>
    /// Gets the keys the target decodes each input with: the P-256, Ed25519 and X25519 keys of the harness.
    /// </summary>
    private static SecretKey[] Keys { get; } =
    [FuzzServices.EcKey, FuzzServices.Ed25519Key, FuzzServices.X25519Key];

    /// <summary>
    /// Parses the input as a JOSE message and decodes it with each asymmetric key.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzServices.TryDecodeText(input, out var text))
            return;

        var serializer = FuzzServices.Get<IJoseSerializer>();
        foreach (var key in Keys)
        {
            FuzzServices.Attempt(
                Name,
                () =>
                {
                    var token = serializer.Parse(text);
                    FuzzServices.Wait(ct => serializer.DecodeAsync(token, key, ct));
                },
                static exception => exception is JoseException
            );
        }
    }

    /// <summary>
    /// Writes the seeds, in each serialization: a JWS signed with <c>ES256</c> and with <c>EdDSA</c>, a JWE encrypted
    /// to the P-256 key with <c>ECDH-ES</c>, and a JWE encrypted to the X25519 key with <c>ECDH-ES+A128KW</c>.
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
            !algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                out var es256
            )
            || !algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.EdDsa,
                out var edDsa
            )
            || !algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.EcdhEs,
                out var ecdhEs
            )
            || !algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.EcdhEsAes128,
                out var ecdhEsA128Kw
            )
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                out var a256Gcm
            )
        )
            throw new InvalidOperationException("An algorithm of the seeds is not registered.");

        JoseSerializationFormat[] formats =
        [
            JoseSerializationFormat.Compact,
            JoseSerializationFormat.Flattened,
            JoseSerializationFormat.General,
        ];
        foreach (var format in formats)
        {
            var es256Jws = await serializer
                .CreateEncoder(
                    new JoseSigningParameters(new JoseSigningCredentials(FuzzServices.EcKey, es256))
                    {
                        Format = format,
                    }
                )
                .EncodeAsync(Payload, cancellationToken);
            seeds.Write($"jws-es256-{format}", es256Jws);

            var edDsaJws = await serializer
                .CreateEncoder(
                    new JoseSigningParameters(
                        new JoseSigningCredentials(FuzzServices.Ed25519Key, edDsa)
                    )
                    {
                        Format = format,
                    }
                )
                .EncodeAsync(Payload, cancellationToken);
            seeds.Write($"jws-eddsa-{format}", edDsaJws);

            var ecdhJwe = await serializer
                .CreateEncoder(
                    new JoseEncryptionParameters(
                        new JoseEncryptionCredentials(FuzzServices.EcKey, ecdhEs, a256Gcm)
                    )
                    {
                        Format = format,
                    }
                )
                .EncodeAsync(Payload, cancellationToken);
            seeds.Write($"jwe-ecdh-p256-{format}", ecdhJwe);

            var x25519Jwe = await serializer
                .CreateEncoder(
                    new JoseEncryptionParameters(
                        new JoseEncryptionCredentials(FuzzServices.X25519Key, ecdhEsA128Kw, a256Gcm)
                    )
                    {
                        Format = format,
                    }
                )
                .EncodeAsync(Payload, cancellationToken);
            seeds.Write($"jwe-ecdh-x25519-{format}", x25519Jwe);
        }
    }
}
