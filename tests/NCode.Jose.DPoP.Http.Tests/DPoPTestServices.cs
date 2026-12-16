// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Builds the services, the signing credentials and the proof checks the tests use.
/// </summary>
public static class DPoPTestServices
{
    /// <summary>
    /// The signature algorithm that signs the proofs and that the checks allow.
    /// </summary>
    public const string Algorithm = "ES256";

    /// <summary>
    /// Creates a service provider that holds the JOSE library, with its proof service.
    /// </summary>
    public static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Creates signing credentials from a new P-256 key and the <c>ES256</c> algorithm.
    /// </summary>
    public static JoseSigningCredentials CreateCredentials(IServiceProvider services)
    {
        var factory = services.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = factory.CreateEcc(new KeyMetadata { KeyId = "dpop" }, ecdsa);
        var collection = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(collection.TryGetSignatureAlgorithm(Algorithm, out var algorithm));
        return new JoseSigningCredentials(secretKey, algorithm);
    }

    /// <summary>
    /// Validates a proof against the request it should be bound to, and fails the test when it is not valid.
    /// </summary>
    public static DPoPProof ValidateProof(
        IServiceProvider services,
        string proof,
        string httpMethod,
        string httpUri,
        string? accessToken = null
    )
    {
        var proofService = services.GetRequiredService<IDPoPProofService>();
        var parameters = new DPoPProofValidationParameters
        {
            HttpMethod = httpMethod,
            HttpUri = httpUri,
            AllowedAlgorithms = [Algorithm],
            Lifetime = TimeSpan.FromMinutes(1),
            AccessToken = accessToken,
        };
        var validation = proofService.ValidateProof(proof, parameters);

        Assert.True(validation.IsValid, validation.FailureReason);
        var validated = validation.Proof;
        return validated;
    }

    /// <summary>
    /// Reads the payload of a compact proof as JSON.
    /// </summary>
    public static JsonElement ReadPayload(string proof) =>
        JsonElement.Parse(
            BinaryTextEncoding.DecodeToArray(proof.Split('.')[1], BinaryTextFormat.Base64UrlStrict)
        );
}
