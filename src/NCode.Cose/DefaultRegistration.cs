// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Cose.Randomness;
using NCode.Cose.Telemetry;
using NCode.Jose.Algorithms;
using NCode.Registration;

namespace NCode.Cose;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;TMarker&gt;</c> to register CBOR Object Signing and Encryption
/// (COSE, RFC 9052 / 9053): the serializer, the algorithms, the key types and curves, and the COSE_Key converter.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409.
[PublicAPI]
public static class DefaultRegistration
{
    /// <summary>
    /// The algorithms that <c>AddCoseLibrary</c> registers. Those that need weaker primitives or serve interoperability
    /// only, HMAC 256/64, AES-CCM with a 64-bit tag, RSAES-OAEP with SHA-1 and RSASSA-PKCS1-v1_5, are offered for an
    /// application to register.
    /// </summary>
    private static CoseAlgorithm[] DefaultAlgorithms { get; } =
    [
        CoseAlgorithms.Es256,
        CoseAlgorithms.Es384,
        CoseAlgorithms.Es512,
        CoseAlgorithms.Esp256,
        CoseAlgorithms.Esp384,
        CoseAlgorithms.Esp512,
        CoseAlgorithms.Es256K,
        CoseAlgorithms.EdDsa,
        CoseAlgorithms.Ed25519,
        CoseAlgorithms.Ed448,
        CoseAlgorithms.Ps256,
        CoseAlgorithms.Ps384,
        CoseAlgorithms.Ps512,
        CoseAlgorithms.MlDsa44,
        CoseAlgorithms.MlDsa65,
        CoseAlgorithms.MlDsa87,
        CoseAlgorithms.HmacSha256,
        CoseAlgorithms.HmacSha384,
        CoseAlgorithms.HmacSha512,
        CoseAlgorithms.A128Gcm,
        CoseAlgorithms.A192Gcm,
        CoseAlgorithms.A256Gcm,
        CoseAlgorithms.AesCcm16Tag128Key128,
        CoseAlgorithms.AesCcm16Tag128Key256,
        CoseAlgorithms.AesCcm64Tag128Key128,
        CoseAlgorithms.AesCcm64Tag128Key256,
        CoseAlgorithms.ChaCha20Poly1305,
        CoseAlgorithms.Direct,
        CoseAlgorithms.A128Kw,
        CoseAlgorithms.A192Kw,
        CoseAlgorithms.A256Kw,
        CoseAlgorithms.RsaesOaepSha256,
        CoseAlgorithms.RsaesOaepSha512,
        CoseAlgorithms.EcdhEsHkdf256,
        CoseAlgorithms.EcdhEsHkdf512,
        CoseAlgorithms.EcdhSsHkdf256,
        CoseAlgorithms.EcdhSsHkdf512,
        CoseAlgorithms.EcdhEsA128Kw,
        CoseAlgorithms.EcdhEsA192Kw,
        CoseAlgorithms.EcdhEsA256Kw,
        CoseAlgorithms.EcdhSsA128Kw,
        CoseAlgorithms.EcdhSsA192Kw,
        CoseAlgorithms.EcdhSsA256Kw,
    ];

    /// <summary>
    /// Gets the AES-128 key wrap that the ECDH algorithms with HKDF use to wrap the content key.
    /// </summary>
    // See ADR-1736.
    private static CoseEcdhKeyWrap A128KeyWrap { get; } =
        new(CoseAlgorithmIdentifiers.A128Kw, AlgorithmNames.KeyManagement.Aes128, 128);

    /// <summary>
    /// Gets the AES-192 key wrap that the ECDH algorithms with HKDF use to wrap the content key.
    /// </summary>
    // See ADR-1736.
    private static CoseEcdhKeyWrap A192KeyWrap { get; } =
        new(CoseAlgorithmIdentifiers.A192Kw, AlgorithmNames.KeyManagement.Aes192, 192);

    /// <summary>
    /// Gets the AES-256 key wrap that the ECDH algorithms with HKDF use to wrap the content key.
    /// </summary>
    // See ADR-1736.
    private static CoseEcdhKeyWrap A256KeyWrap { get; } =
        new(CoseAlgorithmIdentifiers.A256Kw, AlgorithmNames.KeyManagement.Aes256, 256);

    /// <summary>
    /// The ECDH algorithms with HKDF that the COSE package implements itself, which the catalog binds to the
    /// descriptors that name them: those of RFC 9053 §6.3.1, and those of §6.4.1 whose derived key wraps the content key.
    /// </summary>
    // See ADR-1735, ADR-1736 and ADR-1742.
    private static CoseEcdhHkdf[] DefaultEcdhHkdfs { get; } =
    [
        new(AlgorithmNames.KeyManagement.EcdhEsHkdf256, HashAlgorithmName.SHA256),
        new(AlgorithmNames.KeyManagement.EcdhEsHkdf512, HashAlgorithmName.SHA512),
        new(AlgorithmNames.KeyManagement.EcdhSsHkdf256, HashAlgorithmName.SHA256, IsStatic: true),
        new(AlgorithmNames.KeyManagement.EcdhSsHkdf512, HashAlgorithmName.SHA512, IsStatic: true),
        new(
            AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes128,
            HashAlgorithmName.SHA256,
            A128KeyWrap
        ),
        new(
            AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes192,
            HashAlgorithmName.SHA256,
            A192KeyWrap
        ),
        new(
            AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes256,
            HashAlgorithmName.SHA256,
            A256KeyWrap
        ),
        new(
            AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes128,
            HashAlgorithmName.SHA256,
            A128KeyWrap,
            IsStatic: true
        ),
        new(
            AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes192,
            HashAlgorithmName.SHA256,
            A192KeyWrap,
            IsStatic: true
        ),
        new(
            AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes256,
            HashAlgorithmName.SHA256,
            A256KeyWrap,
            IsStatic: true
        ),
    ];

    private static CoseKeyTypeDescriptor[] DefaultKeyTypes { get; } =
    [
        CoseKeyTypeDescriptors.Okp,
        CoseKeyTypeDescriptors.Ec2,
        CoseKeyTypeDescriptors.Rsa,
        CoseKeyTypeDescriptors.Symmetric,
        CoseKeyTypeDescriptors.Akp,
    ];

    private static CoseEllipticCurve[] DefaultCurves { get; } =
    [
        CoseEllipticCurves.P256,
        CoseEllipticCurves.P384,
        CoseEllipticCurves.P521,
        CoseEllipticCurves.X25519,
        CoseEllipticCurves.X448,
        CoseEllipticCurves.Ed25519,
        CoseEllipticCurves.Ed448,
        CoseEllipticCurves.Secp256k1,
    ];

    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="Jose.JoseLibrary"/>, whose
    /// algorithms and secret keys serve COSE.</param>
    extension(IServiceBuilder<Jose.JoseLibrary> builder)
    {
        /// <summary>
        /// Registers the COSE services with the default <see cref="CoseOptions"/>.
        /// </summary>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="CoseLibrary"/>.</returns>
        public IServiceBuilder<CoseLibrary> AddCoseLibrary() =>
            builder.AddCoseLibrary(static _ => { });

        /// <summary>
        /// Registers the COSE services: <see cref="ICoseSerializer"/>, <see cref="ICoseKeyConverter"/>, the default
        /// algorithms, key types and curves, and their catalogs, with the <see cref="CoseOptions"/> the callback
        /// configures, validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the <see cref="CoseOptions"/>.</param>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="CoseLibrary"/>.</returns>
        public IServiceBuilder<CoseLibrary> AddCoseLibrary(Action<CoseOptions> configureOptions)
        {
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;
            var newBuilder = builder.NewBuilder<CoseLibrary>();

            serviceCollection
                .AddOptions<CoseOptions>()
                .Configure(configureOptions)
                .ValidateOnStart();
            serviceCollection.AddOptionsValidator<CoseOptions, CoseOptionsValidator>();

            // The algorithms, key types and curves are data, registered as instances beside any the application
            // registers.
            serviceCollection.TryAddEnumerableInstances(DefaultAlgorithms);
            serviceCollection.TryAddEnumerableInstances(DefaultKeyTypes);
            serviceCollection.TryAddEnumerableInstances(DefaultCurves);
            serviceCollection.TryAddEnumerableInstances(DefaultEcdhHkdfs);

            serviceCollection.TryAddSingleton<ICoseAlgorithmCatalog, DefaultCoseAlgorithmCatalog>();
            serviceCollection.TryAddSingleton<ICoseKeyTypeCatalog, DefaultCoseKeyTypeCatalog>();
            serviceCollection.TryAddSingleton<ICoseKeyConverter, DefaultCoseKeyConverter>();
            serviceCollection.TryAddSingleton<ICoseRandomSource, DefaultCoseRandomSource>();

            // Each operation's duration and span, through the host's meter factory when it registers one (ADR-1635).
            serviceCollection.TryAddSingleton(static serviceProvider =>
            {
                var meterFactory = serviceProvider.GetService<IMeterFactory>();
                return new CoseMetrics(meterFactory);
            });

            serviceCollection.TryAddSingleton<ICoseSerializer, DefaultCoseSerializer>();
            serviceCollection.TryAddSingleton(TimeProvider.System);

            return newBuilder;
        }
    }
}
