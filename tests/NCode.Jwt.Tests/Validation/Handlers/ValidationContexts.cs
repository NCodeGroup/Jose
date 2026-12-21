// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// Creates the services and the <see cref="JwtValidationContext"/> a handler test judges, from a JWS header and
/// payload the test gives.
/// </summary>
internal static class ValidationContexts
{
    /// <summary>
    /// Gets the instant the fake clock of <see cref="CreateProvider()"/> reports.
    /// </summary>
    public static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Creates a service provider with logging, a fake <see cref="TimeProvider"/> fixed at <see cref="UtcNow"/> and
    /// the secrets, JOSE and JWT libraries.
    /// </summary>
    /// <returns>The service provider; the caller disposes it.</returns>
    public static ServiceProvider CreateProvider() => CreateProvider(static _ => { });

    /// <summary>
    /// Creates a service provider as <see cref="CreateProvider()"/> does, then lets the test add services of its own,
    /// such as a data source of signature algorithms.
    /// </summary>
    /// <param name="configureServices">The action that adds the test's services.</param>
    /// <returns>The service provider; the caller disposes it.</returns>
    public static ServiceProvider CreateProvider(Action<IServiceCollection> configureServices)
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        configureServices(serviceCollection);
        return serviceCollection.BuildServiceProvider();
    }

    /// <summary>
    /// Creates a validation context for a token with the given JWS header and payload. The token's signature is not
    /// verified, so the header may name any <c>alg</c>.
    /// </summary>
    /// <param name="provider">The service provider from <see cref="CreateProvider()"/>.</param>
    /// <param name="requirement">The requirement the context holds.</param>
    /// <param name="headerJson">The JWS protected header as JSON.</param>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <returns>The validation context.</returns>
    public static JwtValidationContext Create(
        ServiceProvider provider,
        IJwtValidationRequirement requirement,
        string headerJson,
        string payloadJson
    ) => Create(provider, requirement, headerJson, payloadJson, encryptionHeaderJson: null);

    /// <summary>
    /// Creates a validation context for a token with the given JWS header and payload, enclosed in a JWE with the
    /// given header when one is given, as a Nested JWT is. Neither the signature nor the encryption is checked, so
    /// either header may name any algorithm.
    /// </summary>
    /// <param name="provider">The service provider from <see cref="CreateProvider()"/>.</param>
    /// <param name="requirement">The requirement the context holds.</param>
    /// <param name="headerJson">The JWS protected header as JSON.</param>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="encryptionHeaderJson">The JWE protected header as JSON, or <see langword="null"/> for a token
    /// that isn't encrypted.</param>
    /// <returns>The validation context.</returns>
    public static JwtValidationContext Create(
        ServiceProvider provider,
        IJwtValidationRequirement requirement,
        string headerJson,
        string payloadJson,
        string? encryptionHeaderJson
    )
    {
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        var encodedHeader = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(headerJson),
            BinaryTextFormat.Base64UrlStrict
        );
        var joseToken = provider
            .GetRequiredService<IJoseSerializer>()
            .Parse($"{encodedHeader}.e30.c2ln");
        var decodedJwt = new DecodedJwt(joseToken, JsonElement.Parse(payloadJson), key)
        {
            EncryptionHeader = encryptionHeaderJson is null
                ? null
                : JsonElement.Parse(encryptionHeaderJson),
        };
        return new JwtValidationContext(
            key,
            decodedJwt,
            [requirement],
            new PropertyBagDictionary(),
            provider,
            provider.GetRequiredService<TimeProvider>()
        );
    }
}
