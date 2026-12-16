// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

/// <summary>
/// Proves that the JOSE serializer reads and writes JSON only through the type information of the options in play:
/// the default options resolve the JOSE types from a source-generated context alone, a caller's own type needs a
/// resolver the caller adds, and options without a resolver are refused (ADR-1647).
/// </summary>
public sealed class JoseSerializerJsonTypeInfoTests
{
    private const string Subject = "alice";

    /// <summary>
    /// Builds the services of the JOSE library, with <paramref name="configure"/> applied to its serializer options.
    /// </summary>
    /// <param name="configure">The action that configures the serializer options.</param>
    /// <returns>The services.</returns>
    private static ServiceProvider CreateProvider(Action<JoseSerializerOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        services.Configure(configure);
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Creates an HS256 key and the signing parameters that sign with it and serialize the payload with
    /// <paramref name="jsonOptions"/>.
    /// </summary>
    /// <param name="provider">The services that hold the key factory and the algorithms.</param>
    /// <param name="jsonOptions">The payload's JSON options, or <see langword="null"/> for the serializer's own.</param>
    /// <returns>The key and the signing parameters.</returns>
    private static (SecretKey Key, JoseSigningParameters SigningParameters) CreateSigning(
        ServiceProvider provider,
        JsonSerializerOptions? jsonOptions
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var signingParameters = new JoseSigningParameters(new JoseSigningCredentials(key, hs256))
        {
            JsonOptions = jsonOptions,
        };
        return (key, signingParameters);
    }

    #region EncodeAsync Tests

    [Fact]
    public async Task EncodeAsync_WhenThePayloadTypeIsTheCallers_ThrowsNotSupportedException()
    {
        await using var provider = CreateProvider(_ => { });
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var (_, signingParameters) = CreateSigning(provider, jsonOptions: null);
        var encoder = serializer.CreateEncoder(signingParameters);

        var exception = await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await encoder.EncodeAsync(new TestPayload(Subject), CancellationToken.None)
        );

        Assert.Contains(nameof(TestPayload), exception.Message);
    }

    [Fact]
    public async Task EncodeAsync_WhenTheCallerAddsAResolverForItsType_RoundTripsThePayload()
    {
        await using var provider = CreateProvider(options =>
            options.JsonSerializerOptions.TypeInfoResolverChain.Add(TestPayloadJsonContext.Default)
        );
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var (key, signingParameters) = CreateSigning(provider, jsonOptions: null);

        var token = await serializer
            .CreateEncoder(signingParameters)
            .EncodeAsync(new TestPayload(Subject), CancellationToken.None);
        var result = await serializer.DeserializeAsync<TestPayload>(
            token,
            key,
            CancellationToken.None
        );

        Assert.Equal(new TestPayload(Subject), result);
    }

    [Fact]
    public async Task EncodeAsync_WhenTheJsonOptionsHaveNoTypeInfoResolver_ThrowsInvalidOperationException()
    {
        await using var provider = CreateProvider(_ => { });
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var jsonOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var (_, signingParameters) = CreateSigning(provider, jsonOptions);
        var encoder = serializer.CreateEncoder(signingParameters);
        var payload = new Dictionary<string, object> { ["sub"] = Subject };

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await encoder.EncodeAsync(payload, CancellationToken.None)
        );

        Assert.Contains(nameof(JsonSerializerOptions.TypeInfoResolver), exception.Message);
    }

    #endregion
}
