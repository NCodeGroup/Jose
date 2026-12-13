// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP.Http.Handlers;
using NCode.Jose.DPoP.Http.Nonces;
using NCode.Registration;

namespace NCode.Jose.DPoP.Http;

// See ADR-1633 decisions 3 and 5.
/// <summary>
/// Provides extension methods for <see cref="IHttpClientBuilder"/> to add DPoP proofs to the requests a client
/// sends.
/// </summary>
[PublicAPI]
public static class DPoPProofRegistration
{
    /// <param name="builder">The <see cref="IHttpClientBuilder"/> of the client to add the proofs to.</param>
    extension(IHttpClientBuilder builder)
    {
        /// <summary>
        /// Adds a handler that signs a fresh DPoP proof for each request the client sends and puts it in the
        /// request's <c>DPoP</c> header, keeps the last <c>DPoP-Nonce</c> each origin supplies to the client, and
        /// sends a request once more with the new nonce when the server answers <c>use_dpop_nonce</c> and the body of
        /// the request can be sent again.
        /// </summary>
        /// <param name="jose">The builder that <c>AddJoseLibrary()</c> returned, which proves the proof service is
        /// registered.</param>
        /// <param name="signingCredentials">The function that returns the asymmetric key and signature algorithm that
        /// sign the proofs, called once for each handler the client factory builds.</param>
        /// <returns>The <see cref="IHttpClientBuilder"/> so that additional calls can be chained.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="jose"/> or
        /// <paramref name="signingCredentials"/> is <see langword="null"/>, or the
        /// <see cref="IHttpClientBuilder"/> is <see langword="null"/>.</exception>
        public IHttpClientBuilder AddDPoPProofs(
            IServiceBuilder<JoseLibrary> jose,
            Func<IServiceProvider, JoseSigningCredentials> signingCredentials
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(jose);
            ArgumentNullException.ThrowIfNull(signingCredentials);

            builder.Services.TryAddSingleton<DPoPNonceStore>();

            var clientName = builder.Name;

            return builder.AddHttpMessageHandler(services =>
            {
                var proofService = services.GetRequiredService<IDPoPProofService>();
                var nonceStore = services.GetRequiredService<DPoPNonceStore>();
                var credentials = signingCredentials(services);
                return new DPoPProofHandler(proofService, nonceStore, clientName, credentials);
            });
        }
    }
}
