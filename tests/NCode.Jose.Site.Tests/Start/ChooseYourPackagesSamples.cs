// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Cose;
using NCode.Cwt;
using NCode.Cwt.Validation;
using NCode.Jose.Algorithms;
using NCode.Jose.Discovery;
using NCode.Jose.DPoP;
using NCode.Jose.EdDsa;
using NCode.Jose.Replay;
using NCode.Jose.Secp256k1;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;

namespace NCode.Jose.Site.Start;

/// <summary>
/// The samples of the documentation site's Choose your packages page, <c>docs/site/start/choose-your-packages.mdx</c>.
/// </summary>
public class ChooseYourPackagesSamples
{
    /// <summary>
    /// Registers every library and opt-in package in the order their builders require, resolves one service of each
    /// library and checks that the EdDsa package added its algorithm: <c>GetRequiredService</c> throws when a
    /// registration didn't run. A second provider, built with <c>ValidateOnBuild</c> and <c>ValidateScopes</c>, proves
    /// that every registered service can be constructed.
    /// </summary>
    [Fact]
    public async Task SiteRegisterEveryLibrarySample_Runs()
    {
        // begin-snippet: SiteRegisterEveryLibrary
        var services = new ServiceCollection();
        var secrets = services.AddSecretsLibrary();
        var jose = secrets.AddJoseLibrary().AddEdDsa().AddSecp256k1();
        jose.AddJwtLibrary().AddSdJwt();
        jose.AddCoseLibrary().AddCwtLibrary();
        jose.AddDiscoveryLibrary();
        await using var provider = services.BuildServiceProvider();
        // end-snippet

        _ = provider.GetRequiredService<IJwtValidator>();
        _ = provider.GetRequiredService<ISdJwtIssuer>();
        _ = provider.GetRequiredService<ICoseSerializer>();
        _ = provider.GetRequiredService<ICwtValidator>();
        _ = provider.GetRequiredService<IOptions<DiscoveryOptions>>().Value;

        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        Assert.True(
            algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.Ed25519,
                out _
            )
        );

        await using var validatedProvider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true }
        );
    }

    /// <summary>
    /// Configures the core library's options in the registration chain and checks that each value reaches its
    /// options.
    /// </summary>
    [Fact]
    public async Task SiteConfigureInOneChainSample_Runs()
    {
        // begin-snippet: SiteConfigureInOneChain
        var services = new ServiceCollection();
        services
            .AddSecretsLibrary()
            .AddJoseLibrary(options => options.MaxDecompressedSizeBytes = 65_536)
            .ConfigureReplayCache(options => options.MaxEntries = 10_000)
            .ConfigureDPoPNonces(options =>
                options.RotationPeriod = TimeSpan.FromMinutes(2)
            );
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        Assert.Equal(
            65_536,
            provider
                .GetRequiredService<IOptions<JoseSerializerOptions>>()
                .Value.MaxDecompressedSizeBytes
        );
        Assert.Equal(
            10_000,
            provider
                .GetRequiredService<IOptions<MemoryReplayCacheOptions>>()
                .Value.MaxEntries
        );
        Assert.Equal(
            TimeSpan.FromMinutes(2),
            provider.GetRequiredService<IOptions<DPoPNonceOptions>>().Value.RotationPeriod
        );
    }

    /// <summary>
    /// Configures the same options with <c>Configure&lt;TOptions&gt;</c>, the low-level setup that the chained methods
    /// wrap.
    /// </summary>
    [Fact]
    public async Task SiteConfigureWithOptionsSample_Runs()
    {
        // begin-snippet: SiteConfigureWithOptions
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        services.Configure<JoseSerializerOptions>(options =>
            options.MaxDecompressedSizeBytes = 65_536
        );
        services.Configure<MemoryReplayCacheOptions>(options =>
            options.MaxEntries = 10_000
        );
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var serializerOptions = provider
            .GetRequiredService<IOptions<JoseSerializerOptions>>()
            .Value;
        var replayOptions = provider
            .GetRequiredService<IOptions<MemoryReplayCacheOptions>>()
            .Value;
        Assert.Equal(65_536, serializerOptions.MaxDecompressedSizeBytes);
        Assert.Equal(10_000, replayOptions.MaxEntries);
    }
}
