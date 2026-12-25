// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa.Algorithms;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Jose.JsonWebKeys;
using NCode.LiveCollections;
using NCode.Registration;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.EdDsa;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;TMarker&gt;</c> to register clean-room <c>OKP</c> (RFC 8037)
/// support — the <c>OKP</c> secret-key type, <c>EdDSA</c> signing over Ed25519 and Ed448 (the <c>EdDSA</c>,
/// <c>Ed25519</c> and <c>Ed448</c> <c>JWS</c> signature algorithms, RFC 9864), and <c>ECDH-ES</c> key agreement over
/// X25519 and X448.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="JoseLibrary"/>, whose key types,
    /// algorithms and key agreements the registration adds to.</param>
    extension(IServiceBuilder<JoseLibrary> builder)
    {
        /// <summary>
        /// Registers clean-room <c>OKP</c> support: the <c>OKP</c> secret-key type descriptor (generate / import /
        /// export / deserialize) and its JSON Web Key projection for the Ed25519, Ed448, X25519 and X448 curves, the
        /// <c>EdDSA</c>, <c>Ed25519</c> and <c>Ed448</c> <see cref="SignatureAlgorithm"/> instances (RFC 8037,
        /// RFC 9864), and the X25519 and X448 <see cref="IEcdhKeyAgreement"/>, through which the <c>ECDH-ES</c>,
        /// <c>ECDH-ES+A128KW</c>, <c>ECDH-ES+A192KW</c> and <c>ECDH-ES+A256KW</c> key-management algorithms accept
        /// <c>OKP</c> keys (RFC 8037 §3.2). Safe to call more than once.
        /// </summary>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JoseLibrary> AddEdDsa()
        {
            var serviceCollection = builder.ServiceCollection;

            serviceCollection.TryAddEnumerableSingleton<
                ISecretKeyTypeDescriptor,
                OkpSecretKeyTypeDescriptor
            >();

            // See ADR-1592.
            serviceCollection.TryAddEnumerableSingleton<
                IJsonWebKeyProjection,
                OkpJsonWebKeyProjection
            >();

            serviceCollection.TryAddEnumerableSingleton<
                ICollectionDataSource<Algorithm>,
                EdDsaAlgorithmDataSource
            >();

            // See ADR-1390.
            serviceCollection.TryAddEnumerableSingleton<IEcdhKeyAgreement, OkpEcdhKeyAgreement>();

            return builder;
        }
    }
}
