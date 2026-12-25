// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.KeyManagement;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Replay;
using NCode.Jose.Telemetry;
using NCode.LiveCollections;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose;

/// <summary>
/// Provides extension methods for <see cref="IServiceCollection"/> to register the required services needed for using
/// Jose algorithms.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> to configure services for
    /// <c>SecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the required Jose services and algorithms, layered on the <c>SecretsLibrary</c>, with the
        /// default <see cref="JoseSerializerOptions"/>.
        /// </summary>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JoseLibrary> AddJoseLibrary() =>
            builder.AddJoseLibrary(static _ => { });

        /// <summary>
        /// Registers the required Jose services and algorithms, layered on the <c>SecretsLibrary</c>, with the
        /// <see cref="JoseSerializerOptions"/> the callback configures, validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the <see cref="JoseSerializerOptions"/>.</param>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JoseLibrary> AddJoseLibrary(
            Action<JoseSerializerOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;

            var newBuilder = builder.NewBuilder<JoseLibrary>();

            serviceCollection.TryAddSingleton<IAesKeyWrap, DefaultAesKeyWrap>();

            serviceCollection.TryAddSingleton<
                IAlgorithmCollectionProvider,
                DefaultAlgorithmCollectionProvider
            >();

            serviceCollection.TryAddSingleton<ICredentialSelector, DefaultCredentialSelector>();

            serviceCollection.TryAddEnumerableSingleton<
                ICollectionDataSource<Algorithm>,
                DefaultAlgorithmDataSource
            >();

            // The ECDH-ES algorithms serve every key type that has a registered agreement (ADR-1389).
            serviceCollection.TryAddEnumerableSingleton<IEcdhKeyAgreement, EccEcdhKeyAgreement>();

            // ES256, ES384 and ES512 (RFC 7518 §3.4) are registered as data, as a package registers ES256K (ADR-1392).
            serviceCollection.TryAddEnumerableInstance(EccSignatureAlgorithmSpecification.Es256);
            serviceCollection.TryAddEnumerableInstance(EccSignatureAlgorithmSpecification.Es384);
            serviceCollection.TryAddEnumerableInstance(EccSignatureAlgorithmSpecification.Es512);

            // A key's JSON Web Key form is a projection of its key type, checked when the host starts (ADR-1592).
            serviceCollection.TryAddSingleton<
                IJsonWebKeyProjectionCatalog,
                DefaultJsonWebKeyProjectionCatalog
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IJsonWebKeyProjection,
                RsaJsonWebKeyProjection
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IJsonWebKeyProjection,
                EccJsonWebKeyProjection
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IJsonWebKeyProjection,
                AkpJsonWebKeyProjection
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IJsonWebKeyProjection,
                SymmetricJsonWebKeyProjection
            >();

            serviceCollection.AddOptions<JsonWebKeyProjectionStartupCheck>().ValidateOnStart();
            serviceCollection.AddOptionsValidator<
                JsonWebKeyProjectionStartupCheck,
                JsonWebKeyProjectionStartupValidator
            >();

            // The serializer's decompression limit is checked when the host starts (ADR-1611).
            serviceCollection
                .AddOptions<JoseSerializerOptions>()
                .Configure(configureOptions)
                .ValidateOnStart();
            serviceCollection.AddOptionsValidator<
                JoseSerializerOptions,
                JoseSerializerOptionsValidator
            >();

            // Each operation's duration and span, through the host's meter factory when it registers one (ADR-1635).
            serviceCollection.TryAddSingleton(static serviceProvider =>
            {
                var meterFactory = serviceProvider.GetService<IMeterFactory>();
                return new JoseMetrics(meterFactory);
            });

            serviceCollection.TryAddSingleton<IJoseSerializer, JoseSerializer>();
            serviceCollection.TryAddSingleton(TimeProvider.System);
            serviceCollection.TryAddSingleton<IDPoPProofService, DefaultDPoPProofService>();
            serviceCollection.TryAddSingleton<IRemoteKeyProver, DefaultRemoteKeyProver>();

            // The in-memory replay cache and its bound, checked when the host starts (ADR-1628).
            serviceCollection.AddOptions<MemoryReplayCacheOptions>().ValidateOnStart();
            serviceCollection.AddOptionsValidator<
                MemoryReplayCacheOptions,
                MemoryReplayCacheOptionsValidator
            >();
            serviceCollection.TryAddSingleton<IReplayCache, MemoryReplayCache>();

            // The DPoP request validator, and the in-memory nonce service with its rotation period, checked when the
            // host starts (ADR-1627, ADR-1631).
            serviceCollection.AddOptions<DPoPNonceOptions>().ValidateOnStart();
            serviceCollection.AddOptionsValidator<DPoPNonceOptions, DPoPNonceOptionsValidator>();
            serviceCollection.TryAddSingleton<IDPoPNonceService, MemoryDPoPNonceService>();
            serviceCollection.TryAddSingleton<IDPoPRequestValidator, DefaultDPoPRequestValidator>();

            return newBuilder;
        }
    }
}
