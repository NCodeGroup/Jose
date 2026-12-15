// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Encrypts a payload as a JWE with ECDH-ES key agreement, A256GCM and DEFLATE compression, and decrypts it.
/// </summary>
// See ADR-1647.
internal static class JweRoundTrip
{
    private const string Payload = """{"ssn":"123-45-6789"}""";

    /// <summary>
    /// Encrypts and decrypts the JWE.
    /// </summary>
    /// <param name="services">The services that hold the JOSE serializer, the key factory and the algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the decrypted payload is the encrypted one; otherwise,
    /// <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var serializer = services.GetRequiredService<IJoseSerializer>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetKeyManagementAlgorithm("ECDH-ES", out var ecdhEs)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
            || !algorithms.TryGetCompressionAlgorithm("DEF", out var deflate)
        )
            return false;

        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var key = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdh);
        var encoder = serializer.CreateEncoder(
            new JoseEncryptionParameters(
                new JoseEncryptionCredentials(key, ecdhEs, a256Gcm, deflate)
            )
        );
        var token = await encoder.EncodeAsync(Payload, cancellationToken);
        var decrypted = await serializer.DecodeAsync(token, key, cancellationToken);

        return decrypted == Payload;
    }
}
