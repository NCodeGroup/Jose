// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Cose.Randomness;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Cose.Tests;

/// <summary>
/// The real composition the COSE tests run against: the Secrets, JOSE, EdDSA and COSE libraries over a fake clock.
/// </summary>
internal sealed class CoseTestHost : IAsyncDisposable
{
    /// <summary>
    /// The name of the library's internal key agreement over the NIST curves, which a fixed ephemeral key replaces.
    /// It is the name of <c>EccEcdhKeyAgreement</c> in NCode.Jose, an internal type that this project can't reference,
    /// so a rename of that type must change this constant too.
    /// </summary>
    private const string NistKeyAgreementName = "EccEcdhKeyAgreement";

    public static DateTimeOffset StartTime { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    public CoseTestHost(
        Action<CoseOptions>? configureOptions = null,
        QueueRandomSource? randomSource = null,
        IEnumerable<CoseAlgorithm>? extraAlgorithms = null,
        ECParameters? ephemeralKey = null
    )
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddMetrics();
        serviceCollection.AddSingleton<TimeProvider>(TimeProvider);
        if (randomSource is not null)
            serviceCollection.AddSingleton<ICoseRandomSource>(randomSource);

        var jose = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        var cose = configureOptions is null
            ? jose.AddCoseLibrary()
            : jose.AddCoseLibrary(configureOptions);
        foreach (var algorithm in extraAlgorithms ?? [])
            cose.AddCoseAlgorithm(algorithm);

        if (ephemeralKey is { } fixedKey)
            UseEphemeralKey(serviceCollection, fixedKey);

        Services = serviceCollection.BuildServiceProvider();
    }

    public FakeTimeProvider TimeProvider { get; } = new(StartTime);

    public ServiceProvider Services { get; }

    public ICoseSerializer Serializer => Services.GetRequiredService<ICoseSerializer>();

    public ICoseKeyConverter KeyConverter => Services.GetRequiredService<ICoseKeyConverter>();

    public ICoseAlgorithmCatalog Algorithms => Services.GetRequiredService<ICoseAlgorithmCatalog>();

    public ISecretKeyFactory KeyFactory => Services.GetRequiredService<ISecretKeyFactory>();

    public ISecretKeyTypeCatalog SecretKeyTypes =>
        Services.GetRequiredService<ISecretKeyTypeCatalog>();

    public ValueTask DisposeAsync() => Services.DisposeAsync();

    /// <summary>
    /// Replaces the library's key agreement over the NIST curves with one that agrees with the ephemeral key given.
    /// </summary>
    /// <param name="serviceCollection">The services the host builds.</param>
    /// <param name="ephemeralKey">The curve and the private scalar of the ephemeral key.</param>
    private static void UseEphemeralKey(
        ServiceCollection serviceCollection,
        ECParameters ephemeralKey
    )
    {
        var descriptor = serviceCollection.Single(item =>
            item.ServiceType == typeof(IEcdhKeyAgreement)
            && item.ImplementationType?.Name == NistKeyAgreementName
        );
        var implementationType = descriptor.ImplementationType
            ?? throw new InvalidOperationException(
                "The NIST key agreement has no implementation type."
            );
        serviceCollection.Remove(descriptor);
        serviceCollection.AddSingleton<IEcdhKeyAgreement>(serviceProvider =>
        {
            var inner = (IEcdhKeyAgreement)
                ActivatorUtilities.CreateInstance(serviceProvider, implementationType);
            return new FixedEphemeralEcdhKeyAgreement(inner, ephemeralKey);
        });
    }
}
