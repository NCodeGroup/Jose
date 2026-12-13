// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Endpoints;

// See ADR-1625 decisions 4 to 6 and ADR-1626 decisions 2 and 3.
/// <summary>
/// Answers a request for a JSON Web Key Set with the public halves of the unexpired keys of a key collection provider.
/// </summary>
/// <param name="projectionCatalog">The catalog of the JSON Web Key forms of the key types.</param>
/// <param name="keyCollectionProvider">The provider whose keys the endpoint publishes.</param>
/// <param name="timeProvider">The provider of the time at which a key's expiry is judged.</param>
/// <param name="cacheMaxAge">How long a client may cache the set.</param>
internal class JsonWebKeySetEndpoint(
    IJsonWebKeyProjectionCatalog projectionCatalog,
    ISecretKeyCollectionProvider keyCollectionProvider,
    TimeProvider timeProvider,
    TimeSpan cacheMaxAge
)
{
    /// <summary>
    /// The media type of a JSON Web Key Set.
    /// </summary>
    public const string MediaType = "application/jwk-set+json";

    /// <summary>
    /// Gets the catalog of the JSON Web Key forms of the key types.
    /// </summary>
    private IJsonWebKeyProjectionCatalog ProjectionCatalog { get; } = projectionCatalog;

    /// <summary>
    /// Gets the provider whose keys the endpoint publishes.
    /// </summary>
    private ISecretKeyCollectionProvider KeyCollectionProvider { get; } = keyCollectionProvider;

    /// <summary>
    /// Gets the provider of the time at which a key's expiry is judged.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the value of the <c>Cache-Control</c> header, <c>max-age=</c> and the whole seconds of the cache's maximum
    /// age.
    /// </summary>
    public string CacheControl { get; } =
        "max-age="
        + (cacheMaxAge.Ticks / TimeSpan.TicksPerSecond).ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Creates the set of the public halves of the provider's keys, in the collection's order, leaving out a key that
    /// has expired, a key whose type has no projection and a key that has no public JSON Web Key, such as a symmetric
    /// key.
    /// </summary>
    /// <returns>The JSON Web Key Set to publish.</returns>
    public JsonWebKeySet CreateKeySet()
    {
        var now = TimeProvider.GetUtcNow();
        var collection = KeyCollectionProvider.Collection;
        var keys = new List<JsonWebKey>(collection.Count);
        foreach (var secretKey in collection)
        {
            if (
                secretKey.Metadata.IsExpired(now)
                || !ProjectionCatalog.TryGet(secretKey.KeyType, out var projection)
                || projection.ExportPublicKey(secretKey) is not { } publicKey
            )
            {
                continue;
            }

            keys.Add(publicKey);
        }

        return new JsonWebKeySet(keys);
    }

    /// <summary>
    /// Computes the strong entity tag of a body, the base64url of its SHA-256 in double quotes.
    /// </summary>
    /// <param name="body">The bytes of the response body.</param>
    /// <returns>The entity tag, with its double quotes.</returns>
    public static string ComputeEntityTag(ReadOnlySpan<byte> body)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(body, hash);
        var encoded = BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64UrlStrict);
        return $"\"{encoded}\"";
    }

    /// <summary>
    /// Answers a GET or HEAD for the set: an <c>If-None-Match</c> that holds the tag, compared weakly, or <c>*</c> gets
    /// 304 with no body, any other request 200 with the set, whose body a HEAD doesn't get, and every answer carries
    /// <c>ETag</c> and <c>Cache-Control</c>.
    /// </summary>
    /// <remarks>
    /// This method is the body of the <see cref="RequestDelegate"/> that the mapped endpoint runs, so it returns a
    /// <see cref="Task"/> and takes its cancellation from <see cref="HttpContext.RequestAborted"/>.
    /// </remarks>
    /// <param name="context">The context of the request.</param>
    /// <returns>A task that completes when the response is written.</returns>
    public async Task InvokeAsync(HttpContext context)
    {
        var json = CreateKeySet().ToJsonString();
        var body = SecureEncoding.UTF8.GetBytes(json);
        var entityTag = ComputeEntityTag(body);

        var response = context.Response;
        response.Headers.CacheControl = CacheControl;
        response.Headers.ETag = entityTag;

        // An If-None-Match that doesn't parse holds no entity tag, so it matches nothing and the request gets 200 with
        // the set, as one that names another tag does: it never earns a 304, and a 400 would cut the client off from
        // the keys it needs to verify tokens.
        var ifNoneMatch = context.Request.GetTypedHeaders().IfNoneMatch;
        if (Matches(ifNoneMatch, entityTag))
        {
            response.StatusCode = StatusCodes.Status304NotModified;
            return;
        }

        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = MediaType;
        response.ContentLength = body.Length;
        if (HttpMethods.IsHead(context.Request.Method))
        {
            return;
        }

        await response.Body.WriteAsync(body, context.RequestAborted);
    }

    /// <summary>
    /// Says when an <c>If-None-Match</c> header matches an entity tag, comparing weakly or by <c>*</c>.
    /// </summary>
    /// <param name="ifNoneMatch">The entity tags of the header, empty when it is absent or doesn't parse.</param>
    /// <param name="entityTag">The entity tag of the response.</param>
    /// <returns><see langword="true"/> when a candidate matches; otherwise, <see langword="false"/>.</returns>
    private static bool Matches(IList<EntityTagHeaderValue> ifNoneMatch, string entityTag)
    {
        var current = new EntityTagHeaderValue(entityTag);
        foreach (var candidate in ifNoneMatch)
        {
            if (
                candidate.Equals(EntityTagHeaderValue.Any)
                || candidate.Compare(current, useStrongComparison: false)
            )
            {
                return true;
            }
        }

        return false;
    }
}
