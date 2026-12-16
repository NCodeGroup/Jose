// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

// BenchmarkDotNet calls a setup or benchmark method with no argument and awaits the Task or ValueTask it returns.
#pragma warning disable NCJ0002, NCJ0003

/// <summary>
/// Measures an <c>ES256</c> JWT issuance and its validation with a key the caller holds, with a remote key set the
/// source has cached, and with one the source fetches again on every lookup.
/// </summary>
[MemoryDiagnoser]
public class JwtBenchmarks
{
    /// <summary>
    /// The name of the key set source whose answer is cached.
    /// </summary>
    private const string CachedSource = "cached";

    /// <summary>
    /// The name of the key set source whose answer is fetched again on every lookup.
    /// </summary>
    private const string UncachedSource = "uncached";

    /// <summary>
    /// The address of the cached JWK Set.
    /// </summary>
    private const string CachedAddress = BenchmarkInputs.Issuer + "/cached/jwks.json";

    /// <summary>
    /// The address of the JWK Set that is fetched again on every lookup.
    /// </summary>
    private const string UncachedAddress = BenchmarkInputs.Issuer + "/uncached/jwks.json";

    /// <summary>
    /// Gets the shortest minimum lifetime and refresh cooldown that the discovery options accept.
    /// </summary>
    private static TimeSpan ShortestInterval { get; } = TimeSpan.FromTicks(1);

    /// <summary>
    /// Initializes a new instance of the <see cref="JwtBenchmarks"/> class.
    /// </summary>
    public JwtBenchmarks()
    {
        Handler = new KeySetHandler(UncachedAddress);
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary(options =>
            {
                // A no-cache answer lives for the minimum lifetime, so the uncached set expires at once.
                options.MinimumLifetime = ShortestInterval;
                options.RefreshCooldown = ShortestInterval;
            })
            .AddJsonWebKeySetSource(CachedSource, options => options.Address = CachedAddress)
            .AddJsonWebKeySetSource(UncachedSource, options => options.Address = UncachedAddress);
        // One handler instance answers every client, so the setup can read its Requests to prove that the uncached
        // source fetches the set again; the infinite lifetime keeps the factory from rotating it out and disposing it.
        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() => Handler)
            .SetHandlerLifetime(Timeout.InfiniteTimeSpan);
        var provider = services.BuildServiceProvider();

        JwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        Validator = provider.GetRequiredService<IJwtValidator>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm(BenchmarkInputs.Es256, out var es256))
            throw new InvalidOperationException($"{BenchmarkInputs.Es256} is not registered.");

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata
        {
            KeyId = BenchmarkInputs.EcKeyId,
            Algorithm = BenchmarkInputs.Es256,
        };
        var signingKey = keyFactory.CreateEcc(metadata, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(metadata, ecdsa);
        var projections = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        if (!projections.TryGet(signingKey.KeyType, out var projection))
            throw new InvalidOperationException($"No JSON Web Key form for {signingKey.KeyType}.");
        var publicKey = projection.ExportPublicKey(signingKey)
            ?? throw new InvalidOperationException("The key has no public JSON Web Key.");
        Handler.KeySet = $$"""{"keys":[{{publicKey.ToJsonString()}}]}""";

        var now = provider.GetRequiredService<TimeProvider>().GetUtcNow();
        IssuanceParameters = new JwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(signingKey, es256),
            Issuer = BenchmarkInputs.Issuer,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.Add(BenchmarkInputs.TokenLifetime),
            SubjectClaims = [new Claim("sub", "alice")],
        };
        KeyParameters = CreatePolicy().UseValidationKeys([verificationKey]);
        var cached = provider.GetRequiredKeyedService<IJsonWebKeySetSource>(CachedSource);
        CachedParameters = CreatePolicy().UseJsonWebKeySetSource(cached);
        var uncached = provider.GetRequiredKeyedService<IJsonWebKeySetSource>(UncachedSource);
        UncachedParameters = CreatePolicy().UseJsonWebKeySetSource(uncached);
    }

    /// <summary>
    /// Gets the handler that answers the key set requests and counts them.
    /// </summary>
    private KeySetHandler Handler { get; }

    /// <summary>
    /// Gets the issuer that signs the JWT.
    /// </summary>
    private IJwtIssuer JwtIssuer { get; }

    /// <summary>
    /// Gets the validator that validates the JWT.
    /// </summary>
    private IJwtValidator Validator { get; }

    /// <summary>
    /// Gets the parameters that <see cref="Issue"/> issues the JWT with.
    /// </summary>
    private JwtIssuanceParameters IssuanceParameters { get; }

    /// <summary>
    /// Gets the validation parameters that hold the verification key.
    /// </summary>
    private JwtValidationParameters KeyParameters { get; }

    /// <summary>
    /// Gets the validation parameters that read the key set the source has cached.
    /// </summary>
    private JwtValidationParameters CachedParameters { get; }

    /// <summary>
    /// Gets the validation parameters that read the key set the source fetches again on every lookup.
    /// </summary>
    private JwtValidationParameters UncachedParameters { get; }

    /// <summary>
    /// Gets or sets the JWT that the validation benchmarks validate.
    /// </summary>
    private string Jwt { get; set; } = string.Empty;

    /// <summary>
    /// Issues the JWT, validates it with each kind of key, and checks the key sets were fetched as many times as the
    /// benchmarks assume.
    /// </summary>
    /// <returns>A task that completes when the checks pass.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        Jwt = await JwtIssuer.IssueAsync(IssuanceParameters, CancellationToken.None);
        var before = Handler.Requests;
        await ValidateOrThrowAsync(KeyParameters, CancellationToken.None);
        await ValidateOrThrowAsync(CachedParameters, CancellationToken.None);
        await ValidateOrThrowAsync(CachedParameters, CancellationToken.None);
        await ValidateOrThrowAsync(UncachedParameters, CancellationToken.None);
        await ValidateOrThrowAsync(UncachedParameters, CancellationToken.None);
        if (Handler.Requests - before != 3)
            throw new InvalidOperationException(
                $"The key sets were fetched {Handler.Requests - before} times, not 3."
            );
    }

    /// <summary>
    /// Issues a signed JWT.
    /// </summary>
    /// <returns>A task whose result is the compact JWT.</returns>
    [Benchmark]
    public ValueTask<string> Issue() =>
        JwtIssuer.IssueAsync(IssuanceParameters, CancellationToken.None);

    /// <summary>
    /// Validates the JWT with the verification key the caller holds.
    /// </summary>
    /// <returns>A task whose result is the validation result.</returns>
    [Benchmark]
    public ValueTask<JwtValidationResult> Validate() =>
        Validator.ValidateAsync(Jwt, KeyParameters, CancellationToken.None);

    /// <summary>
    /// Validates the JWT with a remote key set the source has cached.
    /// </summary>
    /// <returns>A task whose result is the validation result.</returns>
    [Benchmark]
    public ValueTask<JwtValidationResult> ValidateCachedKeySet() =>
        Validator.ValidateAsync(Jwt, CachedParameters, CancellationToken.None);

    /// <summary>
    /// Validates the JWT with a remote key set the source fetches again on every lookup.
    /// </summary>
    /// <returns>A task whose result is the validation result.</returns>
    [Benchmark]
    public ValueTask<JwtValidationResult> ValidateUncachedKeySet() =>
        Validator.ValidateAsync(Jwt, UncachedParameters, CancellationToken.None);

    /// <summary>
    /// Makes validation parameters that accept <c>ES256</c> from the issuer within the token's lifetime.
    /// </summary>
    /// <returns>The validation parameters, which still need a source of keys.</returns>
    private static JwtValidationParameters CreatePolicy() =>
        new JwtValidationParameters { ValidSignatureAlgorithms = [BenchmarkInputs.Es256] }
            .ValidateIssuer(BenchmarkInputs.Issuer)
            .ValidateTokenLifetime();

    /// <summary>
    /// Validates the JWT and throws when it is not valid.
    /// </summary>
    /// <param name="parameters">The validation parameters.</param>
    /// <param name="cancellationToken">The token that cancels the validation.</param>
    /// <returns>A task that completes when the JWT is valid.</returns>
    private async ValueTask ValidateOrThrowAsync(
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var result = await Validator.ValidateAsync(Jwt, parameters, cancellationToken);
        if (!result.IsValid)
            throw new InvalidOperationException(
                $"The JWT is not valid: {result.FailureCode}.",
                result.Exception
            );
    }
}
#pragma warning restore NCJ0002, NCJ0003
