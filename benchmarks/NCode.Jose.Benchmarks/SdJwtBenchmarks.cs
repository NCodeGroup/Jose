// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

// BenchmarkDotNet calls a setup or benchmark method with no argument and awaits the Task or ValueTask it returns.
#pragma warning disable NCJ0002, NCJ0003

/// <summary>
/// Measures an <c>ES256</c> SD-JWT issuance with three disclosable claims, a holder's presentation of one of them
/// with key binding, and the verifier's verification of that presentation.
/// </summary>
[MemoryDiagnoser]
public class SdJwtBenchmarks
{
    /// <summary>
    /// The audience that the key binding names and the verification requires.
    /// </summary>
    private const string Audience = "https://verifier.example";

    /// <summary>
    /// The nonce that the key binding carries and the verification requires.
    /// </summary>
    private const string Nonce = "n-0S6_WzA2Mj";

    /// <summary>
    /// The name of a disclosable claim that the presentation withholds.
    /// </summary>
    private const string GivenName = "given_name";

    /// <summary>
    /// The name of another disclosable claim that the presentation withholds.
    /// </summary>
    private const string FamilyName = "family_name";

    /// <summary>
    /// The name of the disclosable claim that the presentation discloses.
    /// </summary>
    private const string Birthdate = "birthdate";

    /// <summary>
    /// Initializes a new instance of the <see cref="SdJwtBenchmarks"/> class.
    /// </summary>
    public SdJwtBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary().AddSdJwt();
        var provider = services.BuildServiceProvider();

        SdJwtIssuer = provider.GetRequiredService<ISdJwtIssuer>();
        Holder = provider.GetRequiredService<ISdJwtHolder>();
        Verifier = provider.GetRequiredService<ISdJwtVerifier>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm(BenchmarkInputs.Es256, out var es256))
            throw new InvalidOperationException($"{BenchmarkInputs.Es256} is not registered.");

        using var issuerEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerMetadata = new KeyMetadata { KeyId = "issuer" };
        var issuerKey = keyFactory.CreateEcc(issuerMetadata, issuerEcdsa);
        var issuerPublicKey = keyFactory.CreateEccPublicKey(issuerMetadata, issuerEcdsa);
        using var holderEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "holder" }, holderEcdsa);
        var projections = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        if (!projections.TryGet(holderKey.KeyType, out var projection))
            throw new InvalidOperationException($"No JSON Web Key form for {holderKey.KeyType}.");

        IssuanceParameters = new SdJwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(issuerKey, es256),
            Claims = JsonElement.Parse(
                $$"""
                {
                  "iss": "{{BenchmarkInputs.Issuer}}",
                  "{{GivenName}}": "Alice",
                  "{{FamilyName}}": "Smith",
                  "{{Birthdate}}": "1990-04-01"
                }
                """
            ),
            DisclosablePaths = ["/" + GivenName, "/" + FamilyName, "/" + Birthdate],
            HolderKey = projection.ExportPublicKey(holderKey)
                ?? throw new InvalidOperationException(
                    "The holder key has no public JSON Web Key."
                ),
        };
        HolderCredentials = new JoseSigningCredentials(holderKey, es256);
        VerificationParameters = new SdJwtVerificationParameters
        {
            IssuerJwtParameters = new JwtValidationParameters
            {
                ValidSignatureAlgorithms = [BenchmarkInputs.Es256],
            }
                .UseValidationKeys([issuerPublicKey])
                .ValidateIssuer(BenchmarkInputs.Issuer),
            KeyBinding = new SdJwtKeyBindingRequirement
            {
                Audience = Audience,
                Nonce = Nonce,
                ValidSignatureAlgorithms = [BenchmarkInputs.Es256],
                MaxAge = BenchmarkInputs.TokenLifetime,
            },
        };
    }

    /// <summary>
    /// Gets the issuer that signs the SD-JWT.
    /// </summary>
    private ISdJwtIssuer SdJwtIssuer { get; }

    /// <summary>
    /// Gets the holder that creates the presentation.
    /// </summary>
    private ISdJwtHolder Holder { get; }

    /// <summary>
    /// Gets the verifier that verifies the presentation.
    /// </summary>
    private ISdJwtVerifier Verifier { get; }

    /// <summary>
    /// Gets the parameters that <see cref="Issue"/> issues the SD-JWT with.
    /// </summary>
    private SdJwtIssuanceParameters IssuanceParameters { get; }

    /// <summary>
    /// Gets the credentials that sign the key binding.
    /// </summary>
    private JoseSigningCredentials HolderCredentials { get; }

    /// <summary>
    /// Gets the parameters that the verifier verifies the presentation with.
    /// </summary>
    private SdJwtVerificationParameters VerificationParameters { get; }

    /// <summary>
    /// Gets or sets the parameters that <see cref="Present"/> creates the presentation with.
    /// </summary>
    private SdJwtPresentationParameters? PresentationParameters { get; set; }

    /// <summary>
    /// Gets or sets the presentation that <see cref="Verify"/> verifies.
    /// </summary>
    private string Presentation { get; set; } = string.Empty;

    /// <summary>
    /// Issues the SD-JWT, presents its <c>birthdate</c> disclosure with key binding, and checks that the verifier
    /// accepts the presentation.
    /// </summary>
    /// <returns>A task that completes when the checks pass.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        var sdJwt = await SdJwtIssuer.IssueAsync(IssuanceParameters, CancellationToken.None);
        PresentationParameters = new SdJwtPresentationParameters
        {
            SdJwt = sdJwt,
            Disclosures = [.. sdJwt.Disclosures.Where(d => d.ClaimName == Birthdate)],
            KeyBinding = new SdJwtKeyBindingParameters
            {
                SigningCredentials = HolderCredentials,
                Audience = Audience,
                Nonce = Nonce,
            },
        };
        Presentation = await Holder.CreatePresentationAsync(
            PresentationParameters,
            CancellationToken.None
        );

        var result = await Verifier.VerifyAsync(
            Presentation,
            VerificationParameters,
            CancellationToken.None
        );
        if (!result.IsValid)
            throw new InvalidOperationException(
                $"The presentation is not valid: {result.FailureCode}."
            );
    }

    /// <summary>
    /// Issues a signed SD-JWT with three disclosable claims.
    /// </summary>
    /// <returns>A task whose result is the SD-JWT.</returns>
    [Benchmark]
    public ValueTask<SelectiveDisclosureJwt> Issue() =>
        SdJwtIssuer.IssueAsync(IssuanceParameters, CancellationToken.None);

    /// <summary>
    /// Presents one disclosure with a signed key binding.
    /// </summary>
    /// <returns>A task whose result is the compact presentation.</returns>
    [Benchmark]
    public ValueTask<string> Present() =>
        Holder.CreatePresentationAsync(
            PresentationParameters ?? throw new InvalidOperationException("The setup has not run."),
            CancellationToken.None
        );

    /// <summary>
    /// Verifies the presentation, its issuer signature and its key binding.
    /// </summary>
    /// <returns>A task whose result is the verification result.</returns>
    [Benchmark]
    public ValueTask<SdJwtVerificationResult> Verify() =>
        Verifier.VerifyAsync(Presentation, VerificationParameters, CancellationToken.None);
}
#pragma warning restore NCJ0002, NCJ0003
