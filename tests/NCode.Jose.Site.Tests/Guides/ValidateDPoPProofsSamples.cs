// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class ValidateDPoPProofsSamples
{
    private const string OrdersUri = "https://api.example/orders";

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    private static JoseSigningCredentials CreateCredentials(ServiceProvider provider)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var dpopKey = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "dpop-1", Algorithm = "ES256" }, ecdsa);
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            throw new InvalidOperationException("ES256 is not registered.");
        return new JoseSigningCredentials(dpopKey, es256);
    }

    private static DPoPProofCreationParameters CreateProofCreationParameters(
        JoseSigningCredentials credentials,
        string? accessToken,
        string? nonce
    ) =>
        new()
        {
            SigningCredentials = credentials,
            HttpMethod = "GET",
            HttpUri = OrdersUri,
            AccessToken = accessToken,
            Nonce = nonce,
        };

    private static DPoPProofValidationParameters CreateProofParameters() =>
        new()
        {
            HttpMethod = "GET",
            HttpUri = OrdersUri,
            AllowedAlgorithms = ["ES256"],
            Lifetime = TimeSpan.FromMinutes(1),
        };

    private static string ReadThumbprint(IDPoPProofService proofService, string proof)
    {
        var validation = proofService.ValidateProof(proof, CreateProofParameters());

        Assert.True(validation.IsValid, validation.FailureReason);
        var validated = validation.Proof;
        Assert.NotNull(validated);
        return validated.JwkThumbprint;
    }

    [Fact]
    public async Task SiteDPoPValidateSample_Runs()
    {
        await using var services = CreateProvider();
        var proofService = services.GetRequiredService<IDPoPProofService>();
        var credentials = CreateCredentials(services);
        var cancellationToken = CancellationToken.None;
        const string accessToken = "access-token-1";
        var proof = await proofService.CreateProofAsync(
            CreateProofCreationParameters(credentials, accessToken, null),
            cancellationToken
        );
        var jkt = ReadThumbprint(proofService, proof);

        // begin-snippet: SiteDPoPValidate
        var validator = services.GetRequiredService<IDPoPRequestValidator>();
        var parameters = new DPoPRequestValidationParameters
        {
            Proof = new DPoPProofValidationParameters
            {
                HttpMethod = "GET",
                HttpUri = "https://api.example/orders",
                AllowedAlgorithms = ["ES256", "PS256"],
                Lifetime = TimeSpan.FromMinutes(1),
                AccessToken = accessToken,
            },
            ExpectedJwkThumbprint = jkt,
        };
        var result = await validator.ValidateAsync(proof, parameters, cancellationToken);
        // end-snippet

        Assert.True(result.IsValid);
        var replayed = await validator.ValidateAsync(
            proof,
            parameters,
            cancellationToken
        );
        Assert.Equal(DPoPValidationFailureCodes.ProofReplayed, replayed.FailureCode);
    }

    [Fact]
    public async Task SiteDPoPNonceSample_Runs()
    {
        await using var services = CreateProvider();
        var proofService = services.GetRequiredService<IDPoPProofService>();
        var credentials = CreateCredentials(services);
        var cancellationToken = CancellationToken.None;
        var proofParameters = CreateProofParameters();
        var validator = services.GetRequiredService<IDPoPRequestValidator>();
        var proof = await proofService.CreateProofAsync(
            CreateProofCreationParameters(credentials, null, null),
            cancellationToken
        );

        // begin-snippet: SiteDPoPNonce
        var parameters = new DPoPRequestValidationParameters
        {
            Proof = proofParameters,
            RequireNonce = true,
        };
        var result = await validator.ValidateAsync(proof, parameters, cancellationToken);
        var askForNonce = result.FailureCode == DPoPValidationFailureCodes.UseNonce;
        var dpopNonce = result.Nonce;
        // end-snippet

        Assert.True(askForNonce);
        Assert.False(string.IsNullOrEmpty(dpopNonce));
        var next = await proofService.CreateProofAsync(
            CreateProofCreationParameters(credentials, null, dpopNonce),
            cancellationToken
        );
        var accepted = await validator.ValidateAsync(next, parameters, cancellationToken);
        Assert.True(accepted.IsValid);
    }
}
