// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt.AspNetCore.Endpoints;
using NCode.Secrets.Collections;

namespace NCode.Jwt.AspNetCore;

// See ADR-1625 decisions 2, 3 and 7 and ADR-1626 decisions 2 and 4.
/// <summary>
/// Provides extension methods for <c>IEndpointRouteBuilder</c> that map an endpoint publishing a JSON Web Key
/// Set.
/// </summary>
/// <seealso href="/guides/publish-a-jwk-set/"/>
[PublicAPI]
public static class JsonWebKeySetEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Gets the HTTP methods the endpoint answers.
    /// </summary>
    private static string[] HttpMethodNames { get; } = [HttpMethods.Get, HttpMethods.Head];

    /// <summary>
    /// Gets the longest <see cref="JsonWebKeySetEndpointOptions.CacheMaxAge"/> the endpoint accepts.
    /// </summary>
    private static TimeSpan MaximumCacheMaxAge { get; } = TimeSpan.FromDays(1);

    /// <param name="endpoints">The <c>IEndpointRouteBuilder</c> to add the endpoint to.</param>
    extension(IEndpointRouteBuilder endpoints)
    {
        /// <summary>
        /// Maps a GET and HEAD endpoint that publishes the public halves of the unexpired keys of a key collection
        /// provider as a JSON Web Key Set of the <c>application/jwk-set+json</c> media type, with a <c>max-age</c> in
        /// its <c>Cache-Control</c> header and an <c>ETag</c>. The endpoint adds no CORS policy or authorization rule:
        /// the host adds them to the returned builder.
        /// </summary>
        /// <param name="pattern">The route pattern of the endpoint.</param>
        /// <param name="configureOptions">The action that states the <see cref="JsonWebKeySetEndpointOptions"/> of the
        /// endpoint, or <see langword="null"/> for the defaults.</param>
        /// <returns>The <c>IEndpointConventionBuilder</c> of the endpoint, to add conventions to.</returns>
        /// <exception cref="ArgumentNullException">The <c>IEndpointRouteBuilder</c> is
        /// <see langword="null"/>, or <paramref name="pattern"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="pattern"/> is empty.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The
        /// <see cref="JsonWebKeySetEndpointOptions.CacheMaxAge"/> is below zero or above one day.</exception>
        /// <exception cref="InvalidOperationException">A service the endpoint needs is not registered.</exception>
        public IEndpointConventionBuilder MapJsonWebKeySet(
            string pattern,
            Action<JsonWebKeySetEndpointOptions>? configureOptions = null
        )
        {
            ArgumentNullException.ThrowIfNull(endpoints);
            ArgumentException.ThrowIfNullOrEmpty(pattern);

            var options = new JsonWebKeySetEndpointOptions();
            configureOptions?.Invoke(options);

            var cacheMaxAge = options.CacheMaxAge;
            if (cacheMaxAge < TimeSpan.Zero || cacheMaxAge > MaximumCacheMaxAge)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(configureOptions),
                    cacheMaxAge,
                    "The CacheMaxAge of a JSON Web Key Set endpoint is between zero and one day."
                );
            }

            var services = endpoints.ServiceProvider;
            var projectionCatalog = services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
            var timeProvider = services.GetRequiredService<TimeProvider>();
            var keyCollectionProvider = options.KeyCollectionProvider
                ?? services.GetRequiredService<ISecretKeyCollectionProvider>();

            var endpoint = new JsonWebKeySetEndpoint(
                projectionCatalog,
                keyCollectionProvider,
                timeProvider,
                cacheMaxAge
            );
            RequestDelegate requestDelegate = endpoint.InvokeAsync;
            return endpoints.MapMethods(pattern, HttpMethodNames, requestDelegate);
        }
    }
}
