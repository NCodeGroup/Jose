// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// The host the JSON Web Key Set endpoint tests run against: the endpoint on a TestHost server with a fake clock.
/// </summary>
internal sealed class JsonWebKeySetTestHost(WebApplication app, FakeTimeProvider time)
    : IAsyncDisposable
{
    public const string Path = "/jwks";

    public static DateTimeOffset StartTime { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public WebApplication App { get; } = app;

    public FakeTimeProvider Time { get; } = time;

    public static async ValueTask<JsonWebKeySetTestHost> StartAsync(
        Func<IServiceProvider, IEnumerable<SecretKey>> createKeys,
        Action<JsonWebKeySetEndpointOptions> configure,
        CancellationToken cancellationToken
    )
    {
        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.WebHost.UseTestServer();
        builder.Services.AddSecretsLibrary().AddJoseLibrary();

        var app = builder.Build();

        var keys = createKeys(app.Services);
        var factory = app.Services.GetRequiredService<ISecretKeyCollectionProviderFactory>();
        var provider = factory.CreateStatic(keys);

        app.MapJsonWebKeySet(Path, options =>
        {
            options.KeyCollectionProvider = provider;
            configure(options);
        });

        await app.StartAsync(cancellationToken);

        return new JsonWebKeySetTestHost(app, time);
    }

    public static SecretKey CreateEccKey(IServiceProvider services, KeyMetadata metadata)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return services.GetRequiredService<ISecretKeyFactory>().CreateEcc(metadata, ecdsa);
    }

    public static SecretKey CreateSymmetricKey(IServiceProvider services, string keyId)
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        return services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(metadata, RandomNumberGenerator.GetBytes(32));
    }

    public static SecretKey CreateRsaKey(IServiceProvider services, string keyId)
    {
        using var rsa = RSA.Create(2048);
        return services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateRsa(new KeyMetadata { KeyId = keyId }, rsa);
    }

    public async ValueTask<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string? ifNoneMatch,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(method, Path);
        if (ifNoneMatch is not null)
            request.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch);

        using var client = App.GetTestClient();
        return await client.SendAsync(request, cancellationToken);
    }

    public async ValueTask DisposeAsync() => await App.DisposeAsync();
}
