// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cwt;
using NCode.Cwt.Validation;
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
    /// Registers every library and opt-in package in the order their builders require, then resolves one service of
    /// each library: <c>GetRequiredService</c> throws when a registration didn't run.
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

        Assert.NotNull(provider.GetRequiredService<IJwtValidator>());
        Assert.NotNull(provider.GetRequiredService<ISdJwtIssuer>());
        Assert.NotNull(provider.GetRequiredService<ICoseSerializer>());
        Assert.NotNull(provider.GetRequiredService<ICwtValidator>());
    }
}
