// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Tests;

public class BaseTests : IAsyncDisposable
{
    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    // The key model's default services are internal to it, so the tests take them from the services
    // AddSecretsLibrary() registers. No test disposes them: each key a factory creates protects its
    // material under their per-process key.
    private static IServiceProvider KeyModelServices { get; } = CreateKeyModelServices();

    internal static ISecretKeyMaterialProtector SecretKeyMaterialProtector { get; } =
        KeyModelServices.GetRequiredService<ISecretKeyMaterialProtector>();

    protected static ISecretKeyFactory SecretKeyFactory { get; } =
        KeyModelServices.GetRequiredService<ISecretKeyFactory>();

    internal static IEccCurveCatalog EccCurveCatalog { get; } =
        KeyModelServices.GetRequiredService<IEccCurveCatalog>();

    internal static ISecretKeyTypeCatalog DefaultSecretKeyTypeCatalog { get; } =
        KeyModelServices.GetRequiredService<ISecretKeyTypeCatalog>();

    // A key factory whose elliptic-curve catalog holds the given curves beside the built-in ones, as
    // an application registers a curve of its own.
    protected static ISecretKeyFactory CreateSecretKeyFactory(
        params EccCurveSpecification[] curves
    ) => CreateKeyModelServices(curves).GetRequiredService<ISecretKeyFactory>();

    // A key type's descriptor, from the key type catalog AddSecretsLibrary() registers.
    protected static ISecretKeyTypeDescriptor GetKeyTypeDescriptor(string keyType)
    {
        var catalog = KeyModelServices.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(catalog.TryGet(keyType, out var descriptor));
        return descriptor;
    }

    private static IServiceProvider CreateKeyModelServices(params EccCurveSpecification[] curves)
    {
        var serviceCollection = new ServiceCollection();
        foreach (var curve in curves)
            serviceCollection.AddSingleton(curve);
        serviceCollection.AddSecretsLibrary();
        return serviceCollection.BuildServiceProvider();
    }

    public async ValueTask DisposeAsync()
    {
        await DisposeAsyncCore();
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    [SuppressMessage(
        "Style",
        "VSTHRD200:Use \"Async\" suffix for async methods",
        Justification = "That isn't the recommended MS pattern."
    )]
    protected virtual ValueTask DisposeAsyncCore()
    {
        return ValueTask.CompletedTask;
    }

    protected virtual void Dispose(bool disposing)
    {
        if (!disposing)
            return;
        MockRepository.Verify();
    }

    protected Mock<T> CreateStrictMock<T>(params object[] args)
        where T : class => MockRepository.Create<T>(args);

    protected Mock<T> CreateLooseMock<T>(params object[] args)
        where T : class => MockRepository.Create<T>(MockBehavior.Loose, args);

    protected Mock<T> CreatePartialMock<T>(params object[] args)
        where T : class
    {
        var mock = CreateLooseMock<T>(args);
        mock.CallBase = true;
        return mock;
    }
}
