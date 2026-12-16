// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.DPoP;
using NCode.Jose.Replay;
using NCode.Secrets;

namespace NCode.Jose.Tests;

/// <summary>
/// The C# samples of src/NCode.Jose/README.md, which dotnet mdsnippets copies into it (ADR-1570).
/// </summary>
public class ReadmeSamplesTests
{
    [Fact]
    public async Task JoseRegistrationSample_RegistersTheSerializer()
    {
        var services = new ServiceCollection();

        // begin-snippet: JoseRegistration
        services.AddSecretsLibrary().AddJoseLibrary();
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        _ = provider.GetRequiredService<IJoseSerializer>();
    }

    [Fact]
    public async Task JoseConfigurationSample_ConfiguresTheOptionsInOneChain()
    {
        var services = new ServiceCollection();

        // begin-snippet: JoseConfiguration
        services
            .AddSecretsLibrary()
            .AddJoseLibrary(options => options.MaxDecompressedSizeBytes = 65_536)
            .ConfigureReplayCache(options => options.MaxEntries = 10_000)
            .ConfigureDPoPNonces(options => options.RotationPeriod = TimeSpan.FromMinutes(2));
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var serializerOptions = provider
            .GetRequiredService<IOptions<JoseSerializerOptions>>()
            .Value;
        Assert.Equal(65_536, serializerOptions.MaxDecompressedSizeBytes);
        var replayOptions = provider.GetRequiredService<IOptions<MemoryReplayCacheOptions>>().Value;
        Assert.Equal(10_000, replayOptions.MaxEntries);
        var nonceOptions = provider.GetRequiredService<IOptions<DPoPNonceOptions>>().Value;
        Assert.Equal(TimeSpan.FromMinutes(2), nonceOptions.RotationPeriod);
    }

    [Fact]
    public async Task JoseLowLevelConfigurationSample_ConfiguresTheSameOptions()
    {
        var services = new ServiceCollection();

        // begin-snippet: JoseLowLevelConfiguration
        services.AddSecretsLibrary().AddJoseLibrary();
        services.Configure<JoseSerializerOptions>(options =>
            options.MaxDecompressedSizeBytes = 65_536
        );
        services.Configure<MemoryReplayCacheOptions>(options => options.MaxEntries = 10_000);
        services.Configure<DPoPNonceOptions>(options =>
            options.RotationPeriod = TimeSpan.FromMinutes(2)
        );
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var serializerOptions = provider
            .GetRequiredService<IOptions<JoseSerializerOptions>>()
            .Value;
        Assert.Equal(65_536, serializerOptions.MaxDecompressedSizeBytes);
        var replayOptions = provider.GetRequiredService<IOptions<MemoryReplayCacheOptions>>().Value;
        Assert.Equal(10_000, replayOptions.MaxEntries);
        var nonceOptions = provider.GetRequiredService<IOptions<DPoPNonceOptions>>().Value;
        Assert.Equal(TimeSpan.FromMinutes(2), nonceOptions.RotationPeriod);
    }
}
