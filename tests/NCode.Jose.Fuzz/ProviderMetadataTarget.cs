// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Unicode;
using Microsoft.Extensions.Logging.Abstractions;
using NCode.Jose.Discovery;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Providers;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>provider-metadata</c> target: a provider metadata document, its first byte the kind, JWT VC Issuer
/// Metadata when it is odd and OpenID Connect otherwise, and the rest the document, parsed as the discovery fetcher
/// parses a body and read by the provider metadata reader.
/// </summary>
// See ADR-1692 decision 3 and ADR-1726: a document that fails throws a DiscoveryException.
internal static class ProviderMetadataTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "provider-metadata";

    /// <summary>
    /// The issuer every document is read for.
    /// </summary>
    private const string Issuer = "https://issuer.example";

    /// <summary>
    /// Gets the address the document is read as fetched from, for messages.
    /// </summary>
    private static Uri Address { get; } =
        new("https://issuer.example/.well-known/openid-configuration");

    /// <summary>
    /// Gets the JSON options of the discovery fetcher, which refuse a duplicate member.
    /// </summary>
    private static JsonDocumentOptions ParseOptions { get; } =
        new() { AllowDuplicateProperties = false };

    /// <summary>
    /// Reads the input's first byte as the kind and the rest as a provider metadata document.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty)
            return;

        var kind =
            (input[0] & 1) == 1
                ? ProviderMetadataKinds.JwtVcIssuer
                : ProviderMetadataKinds.OpenIdConfiguration;
        var body = input[1..];

        // The discovery fetcher refuses a body that isn't UTF-8, escapes a lone surrogate or isn't JSON before the
        // reader sees it, with a DiscoveryException of its own.
        if (!Utf8.IsValid(body) || JsonElements.HasUnpairedSurrogateEscape(body))
            return;

        JsonElement document;
        try
        {
            document = JsonElement.Parse(body, ParseOptions);
        }
        catch (JsonException)
        {
            return;
        }

        FuzzServices.Attempt(
            Name,
            () => Read(document, kind),
            static exception => exception is DiscoveryException
        );
    }

    /// <summary>
    /// Writes the seeds: an OpenID Connect document, a JWT VC Issuer Metadata document whose <c>jwks</c> holds the
    /// harness's P-256 public key, and a document of another issuer, each after its kind byte.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        var catalog = FuzzServices.Get<IJsonWebKeyProjectionCatalog>();
        var key = FuzzServices.EcKey;
        var jwk = catalog.TryGet(key.KeyType, out var projection)
            ? projection.ExportPublicKey(key)?.ToJsonString()
            : null;
        if (jwk is null)
            throw new InvalidOperationException("The harness's P-256 key has no public JWK.");

        seeds.Write(
            "openid",
            (char)0
                + """{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","scopes_supported":["openid","email"],"response_types_supported":["code"],"id_token_signing_alg_values_supported":["ES256","RS256"]}"""
        );
        seeds.Write(
            "jwt-vc-issuer",
            (char)1 + $$$"""{"issuer":"https://issuer.example","jwks":{"keys":[{{{jwk}}}]}}"""
        );
        seeds.Write(
            "other-issuer",
            (char)0
                + """{"issuer":"https://other.example","jwks_uri":"https://other.example/jwks"}"""
        );
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Reads a parsed document for the fixed issuer, with a key set reader of the harness's key types.
    /// </summary>
    /// <param name="document">The parsed document.</param>
    /// <param name="kind">The kind of the metadata.</param>
    private static void Read(JsonElement document, string kind)
    {
        var keySetReader = new JsonWebKeySetReader(
            FuzzServices.Get<IJsonWebKeyProjectionCatalog>(),
            FuzzServices.Get<ISecretKeyTypeCatalog>(),
            NullLogger<JsonWebKeySetReader>.Instance
        );
        ProviderMetadataReader.Read(document, Address, Issuer, kind, keySetReader);
    }
}
