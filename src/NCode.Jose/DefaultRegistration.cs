// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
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
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <see cref="IServiceBuilder{T}"/> to configure services for
    /// <see cref="SecretsLibrary"/>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the required Jose services and algorithms, layered on the <see cref="SecretsLibrary"/>.
        /// </summary>
        /// <returns>The <see cref="IServiceBuilder{T}"/> so that additional calls can be chained.</returns>
        public IServiceBuilder<JoseLibrary> AddJoseLibrary()
        {
            var serviceCollection = builder.ServiceCollection;

            var newBuilder = builder.NewBuilder<JoseLibrary>();

            serviceCollection.TryAddSingleton<IAesKeyWrap, DefaultAesKeyWrap>();

            serviceCollection.TryAddSingleton<
                IAlgorithmCollectionProvider,
                DefaultAlgorithmCollectionProvider
            >();

            serviceCollection.TryAddSingleton<ICredentialSelector, DefaultCredentialSelector>();

            var algorithmDataSource = ServiceDescriptor.Singleton<
                ICollectionDataSource<Algorithm>,
                DefaultAlgorithmDataSource
            >();
            serviceCollection.TryAddEnumerable(algorithmDataSource);

            // The ECDH-ES algorithms serve every key type that has a registered agreement (ADR-1389).
            var ecdhKeyAgreement = ServiceDescriptor.Singleton<
                IEcdhKeyAgreement,
                EccEcdhKeyAgreement
            >();
            serviceCollection.TryAddEnumerable(ecdhKeyAgreement);

            // ES256, ES384 and ES512 (RFC 7518 §3.4) are registered as data, as a package registers ES256K (ADR-1392).
            serviceCollection.TryAddEnumerableInstance(EccSignatureAlgorithmSpecification.Es256);
            serviceCollection.TryAddEnumerableInstance(EccSignatureAlgorithmSpecification.Es384);
            serviceCollection.TryAddEnumerableInstance(EccSignatureAlgorithmSpecification.Es512);

            // A key's JSON Web Key form is a projection of its key type, checked when the host starts (ADR-1592).
            serviceCollection.TryAddSingleton<
                IJsonWebKeyProjectionCatalog,
                DefaultJsonWebKeyProjectionCatalog
            >();

            var rsaProjection = ServiceDescriptor.Singleton<
                IJsonWebKeyProjection,
                RsaJsonWebKeyProjection
            >();
            serviceCollection.TryAddEnumerable(rsaProjection);

            var eccProjection = ServiceDescriptor.Singleton<
                IJsonWebKeyProjection,
                EccJsonWebKeyProjection
            >();
            serviceCollection.TryAddEnumerable(eccProjection);

            var akpProjection = ServiceDescriptor.Singleton<
                IJsonWebKeyProjection,
                AkpJsonWebKeyProjection
            >();
            serviceCollection.TryAddEnumerable(akpProjection);

            var symmetricProjection = ServiceDescriptor.Singleton<
                IJsonWebKeyProjection,
                SymmetricJsonWebKeyProjection
            >();
            serviceCollection.TryAddEnumerable(symmetricProjection);

            serviceCollection.AddOptions<JsonWebKeyProjectionStartupCheck>().ValidateOnStart();
            var projectionStartupValidator = ServiceDescriptor.Singleton<
                IValidateOptions<JsonWebKeyProjectionStartupCheck>,
                JsonWebKeyProjectionStartupValidator
            >();
            serviceCollection.TryAddEnumerable(projectionStartupValidator);

            // The serializer's decompression limit is checked when the host starts (ADR-1611).
            serviceCollection.AddOptions<JoseSerializerOptions>().ValidateOnStart();
            var serializerOptionsValidator = ServiceDescriptor.Singleton<
                IValidateOptions<JoseSerializerOptions>,
                JoseSerializerOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(serializerOptionsValidator);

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
            var replayCacheOptionsValidator = ServiceDescriptor.Singleton<
                IValidateOptions<MemoryReplayCacheOptions>,
                MemoryReplayCacheOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(replayCacheOptionsValidator);
            serviceCollection.TryAddSingleton<IReplayCache, MemoryReplayCache>();

            // The DPoP request validator, and the in-memory nonce service with its rotation period, checked when the
            // host starts (ADR-1627, ADR-1631).
            serviceCollection.AddOptions<DPoPNonceOptions>().ValidateOnStart();
            var nonceOptionsValidator = ServiceDescriptor.Singleton<
                IValidateOptions<DPoPNonceOptions>,
                DPoPNonceOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(nonceOptionsValidator);
            serviceCollection.TryAddSingleton<IDPoPNonceService, MemoryDPoPNonceService>();
            serviceCollection.TryAddSingleton<IDPoPRequestValidator, DefaultDPoPRequestValidator>();

            return newBuilder;
        }
    }
}
