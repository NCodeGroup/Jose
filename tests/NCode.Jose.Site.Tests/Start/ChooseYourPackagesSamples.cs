// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Cose;
using NCode.Cwt;
using NCode.Cwt.Validation;
using NCode.Jose.Algorithms;
using NCode.Jose.Discovery;
using NCode.Jose.EdDsa;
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
}
