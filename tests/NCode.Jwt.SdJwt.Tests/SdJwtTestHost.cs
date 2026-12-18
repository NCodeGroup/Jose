// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Tests.ContributedKeyTypes;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jwt.SdJwt.Tests;

/// <summary>
/// The real composition the SD-JWT tests run against: the Secrets, JOSE, JWT and SD-JWT libraries over a fake clock,
/// with an issuer key, a holder key and a stranger key on P-256.
/// </summary>
public sealed class SdJwtTestHost : IAsyncDisposable
{
    public const string IssuerKeyId = "issuer";
    public const string HolderKeyId = "holder";
    public const string StrangerKeyId = "stranger";
    public const string Es256 = AlgorithmNames.DigitalSignature.EcdsaSha256;

    /// <summary>
    /// The audience of the Key Binding JWT the tests present.
    /// </summary>
    public const string Audience = "https://verifier.example";

    /// <summary>
    /// The nonce of the Key Binding JWT the tests present.
    /// </summary>
    public const string Nonce = "n-0S6_WzA2Mj";

    public static DateTimeOffset StartTime { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Registers the made-up <c>XKP</c> key type, whose private member <c>sk</c> no standard key type uses, so a test can
    /// reach a check that only that type's own JSON Web Key rules can trip.
    /// </summary>
    public static void AddXkpKeyType(IServiceCollection services)
    {
        var descriptor = ServiceDescriptor.Singleton<
            ISecretKeyTypeDescriptor,
            XkpSecretKeyTypeDescriptor
        >();
        services.TryAddEnumerable(descriptor);

        var projection = ServiceDescriptor.Singleton<
            IJsonWebKeyProjection,
            XkpJsonWebKeyProjection
        >();
        services.TryAddEnumerable(projection);
    }

    /// <summary>
    /// Creates what the verifier requires of the Key Binding JWT the tests present: the given audience and nonce,
    /// <c>ES256</c> and a five-minute age.
    /// </summary>
    /// <param name="audience">The audience the Key Binding JWT must carry, <see cref="Audience"/> by default.</param>
    /// <param name="nonce">The nonce the Key Binding JWT must carry, <see cref="Nonce"/> by default.</param>
    /// <returns>The requirement.</returns>
    public static SdJwtKeyBindingRequirement CreateKeyBindingRequirement(
        string audience = Audience,
        string nonce = Nonce
    ) =>
        new()
        {
            Audience = audience,
            Nonce = nonce,
            ValidSignatureAlgorithms = [Es256],
            MaxAge = TimeSpan.FromMinutes(5),
        };

    /// <summary>
    /// Initializes the composition over a fake clock and creates its keys.
    /// </summary>
    /// <param name="configureOptions">Configures the SD-JWT options, or <see langword="null"/> for their defaults.
    /// </param>
    /// <param name="configureServices">Changes the services once the libraries are added, or <see langword="null"/>.
    /// </param>
    /// <param name="startTime">The time the clock starts at, or <see langword="null"/> for <see cref="StartTime"/>.
    /// </param>
    public SdJwtTestHost(
        Action<SdJwtOptions>? configureOptions = null,
        Action<IServiceCollection>? configureServices = null,
        DateTimeOffset? startTime = null
    )
    {
        TimeProvider = new FakeTimeProvider(startTime ?? StartTime);
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddMetrics();
        serviceCollection.AddSingleton<TimeProvider>(TimeProvider);
        var jwt = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        if (configureOptions is null)
            jwt.AddSdJwt();
        else
            jwt.AddSdJwt(configureOptions);
        configureServices?.Invoke(serviceCollection);
        ServiceProvider = serviceCollection.BuildServiceProvider();

        var secretKeyFactory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        IssuerKey = CreateEccKey(secretKeyFactory, IssuerKeyId);
        HolderKey = CreateEccKey(secretKeyFactory, HolderKeyId);
        StrangerKey = CreateEccKey(secretKeyFactory, StrangerKeyId);
    }

    /// <summary>
    /// Gets the fake clock of the composition, which starts at the start time the constructor takes.
    /// </summary>
    public FakeTimeProvider TimeProvider { get; }

    public ServiceProvider ServiceProvider { get; }

    public SecretKey IssuerKey { get; }

    public SecretKey HolderKey { get; }

    public SecretKey StrangerKey { get; }

    public IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    public IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    public ISdJwtIssuer Issuer => ServiceProvider.GetRequiredService<ISdJwtIssuer>();

    public ISdJwtHolder Holder => ServiceProvider.GetRequiredService<ISdJwtHolder>();

    public ISdJwtVerifier Verifier => ServiceProvider.GetRequiredService<ISdJwtVerifier>();

    public JoseSigningCredentials IssuerCredentials => CreateCredentials(IssuerKey);

    public JoseSigningCredentials HolderCredentials => CreateCredentials(HolderKey);

    public JoseSigningCredentials StrangerCredentials => CreateCredentials(StrangerKey);

    public JsonWebKey HolderJwk => ExportPublicJwk(HolderKey);

    public JoseSigningCredentials CreateCredentials(
        SecretKey secretKey,
        string algorithmName = Es256
    ) =>
        Algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm)
            ? new JoseSigningCredentials(secretKey, algorithm)
            : throw new InvalidOperationException(algorithmName);

    public JsonWebKey ExportPublicJwk(SecretKey secretKey)
    {
        var catalog = ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(catalog.TryGet(secretKey.KeyType, out var projection));
        var exported = projection.ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        return exported;
    }

    /// <summary>
    /// Creates the options the holder signs a Key Binding JWT with: its credentials, <see cref="Audience"/> and
    /// <see cref="Nonce"/>.
    /// </summary>
    /// <returns>The options.</returns>
    public SdJwtKeyBindingParameters CreateKeyBindingParameters() =>
        new()
        {
            SigningCredentials = HolderCredentials,
            Audience = Audience,
            Nonce = Nonce,
        };

    /// <summary>
    /// Presents an SD-JWT with every disclosure, and with a Key Binding JWT when asked.
    /// </summary>
    /// <param name="sdJwt">The issued SD-JWT.</param>
    /// <param name="withKeyBinding"><c>true</c> to add a Key Binding JWT.</param>
    /// <param name="cancellationToken">A token to cancel the presentation.</param>
    /// <returns>The presentation.</returns>
    public ValueTask<string> PresentAsync(
        SelectiveDisclosureJwt sdJwt,
        bool withKeyBinding,
        CancellationToken cancellationToken
    ) =>
        Holder.CreatePresentationAsync(
            new SdJwtPresentationParameters
            {
                SdJwt = sdJwt,
                Disclosures = [.. sdJwt.Disclosures],
                KeyBinding = withKeyBinding ? CreateKeyBindingParameters() : null,
            },
            cancellationToken
        );

    /// <summary>
    /// The whole policy of the issuer-signed JWT: the issuer's key and <c>ES256</c>.
    /// </summary>
    public JwtValidationParameters CreateIssuerJwtParameters(SecretKey? issuerKey = null) =>
        new() { ValidationKeys = [issuerKey ?? IssuerKey], ValidSignatureAlgorithms = [Es256] };

    /// <summary>
    /// Creates the parameters that validate the issuer-signed JWT with the issuer's key and a clock skew.
    /// </summary>
    /// <param name="clockSkew">The clock skew of the parameters.</param>
    /// <returns>The parameters.</returns>
    public JwtValidationParameters CreateIssuerJwtParameters(TimeSpan clockSkew) =>
        new()
        {
            ValidationKeys = [IssuerKey],
            ValidSignatureAlgorithms = [Es256],
            ClockSkew = clockSkew,
        };

    /// <summary>
    /// Signs a hand-built issuer-signed JWT payload with the issuer's key, for presentations the issuer never makes.
    /// </summary>
    public ValueTask<string> SignIssuerJwtAsync(
        string payloadJson,
        string tokenType,
        CancellationToken cancellationToken
    ) => SignJwtAsync(IssuerCredentials, payloadJson, tokenType, cancellationToken);

    public ValueTask<string> SignJwtAsync(
        JoseSigningCredentials credentials,
        string payloadJson,
        string tokenType,
        CancellationToken cancellationToken
    )
    {
        var signature = new JoseSignatureParameters(credentials) { TokenType = tokenType };
        var encoder = JoseSerializer.CreateEncoder(new JoseSigningParameters(signature));
        return encoder.EncodeAsync(payloadJson, cancellationToken);
    }

    /// <summary>
    /// Encloses a compact JWS in a JWE to the specified elliptic-curve key, with <c>cty</c> <c>JWT</c>, as a Nested JWT
    /// (RFC 7519 §5.2).
    /// </summary>
    public ValueTask<string> EncloseInJweAsync(
        string jws,
        SecretKey recipientKey,
        CancellationToken cancellationToken
    )
    {
        if (
            !Algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.EcdhEsAes128,
                out var keyManagement
            )
        )
            throw new InvalidOperationException(AlgorithmNames.KeyManagement.EcdhEsAes128);

        if (
            !Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes128CbcHmacSha256,
                out var contentEncryption
            )
        )
            throw new InvalidOperationException(
                AlgorithmNames.AuthenticatedEncryption.Aes128CbcHmacSha256
            );

        var credentials = new JoseEncryptionCredentials(
            recipientKey,
            keyManagement,
            contentEncryption
        );
        var options = new JoseEncryptionParameters(credentials)
        {
            ProtectedHeaders = new Dictionary<string, object>
            {
                [JoseClaimNames.Header.Cty] = JoseTokenTypes.Jwt,
            },
        };
        return JoseSerializer.CreateEncoder(options).EncodeAsync(jws, cancellationToken);
    }

    /// <summary>
    /// Decodes a JWT with the specified key, which verifies its signature.
    /// </summary>
    public ValueTask<JsonElement> DecodePayloadAsync(
        string jwt,
        SecretKey secretKey,
        CancellationToken cancellationToken
    ) => JoseSerializer.DeserializeAsync<JsonElement>(jwt, secretKey, cancellationToken);

    public async ValueTask DisposeAsync() => await ServiceProvider.DisposeAsync();

    private static SecretKey CreateEccKey(ISecretKeyFactory secretKeyFactory, string keyId) =>
        secretKeyFactory.CreateEcc(
            new KeyMetadata { KeyId = keyId },
            ECDsa.Create(ECCurve.NamedCurves.nistP256)
        );
}
