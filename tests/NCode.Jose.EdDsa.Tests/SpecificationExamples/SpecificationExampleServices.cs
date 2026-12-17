// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.KeyTypes;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.SpecificationExamples;

/// <summary>
/// The services the specification example tests resolve the key model, the JOSE library and the <c>OKP</c> key type
/// from, with the <c>OKP</c> key type's descriptor and JSON Web Key projection; each test builds its own and disposes
/// it.
/// </summary>
internal sealed class SpecificationExampleServices : IAsyncDisposable
{
    /// <summary>
    /// Initializes the services with the key model, the JOSE library and the <c>OKP</c> key type, and resolves the
    /// <c>OKP</c> key type's descriptor and projection.
    /// </summary>
    public SpecificationExampleServices()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        var keyTypeCatalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(keyTypeCatalog.TryGet(OkpSecretKey.TypeName, out var descriptor));
        Descriptor = descriptor;
        var projectionCatalog = ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(projectionCatalog.TryGet(OkpSecretKey.TypeName, out var projection));
        Projection = projection;
    }

    /// <summary>
    /// Gets the services the tests resolve the JOSE library and the key model from.
    /// </summary>
    public ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Gets the key type descriptor of <c>OKP</c> keys.
    /// </summary>
    public ISecretKeyTypeDescriptor Descriptor { get; }

    /// <summary>
    /// Gets the JSON Web Key projection of <c>OKP</c> keys.
    /// </summary>
    public IJsonWebKeyProjection Projection { get; }

    /// <summary>
    /// Disposes the services.
    /// </summary>
    public ValueTask DisposeAsync() => ServiceProvider.DisposeAsync();
}
