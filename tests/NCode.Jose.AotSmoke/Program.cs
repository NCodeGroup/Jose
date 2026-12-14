// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cwt;
using NCode.Jose.EdDsa;
using NCode.Jose.Secp256k1;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Secrets;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Runs each round trip of the packages, printing one line for each and then the verdict.
/// </summary>
// See ADR-1647.
internal static class Program
{
    /// <summary>
    /// Runs each round trip in turn, printing <c>&lt;name&gt;: ok</c> or <c>&lt;name&gt;: FAILED</c> for each, then
    /// <c>AOT smoke: PASSED</c> or <c>AOT smoke: FAILED</c>.
    /// </summary>
    /// <returns><c>0</c> when every round trip holds; otherwise, <c>1</c>.</returns>
    private static async Task<int> Main()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary().AddEdDsa().AddSecp256k1();
        jose.AddJwtLibrary().AddSdJwt();
        jose.AddCoseLibrary().AddCwtLibrary();
        await using var provider = services.BuildServiceProvider();

        var roundTrips = new (string Name, Func<ValueTask<bool>> RunAsync)[]
        {
            ("jws", () => JwsRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("jwe", () => JweRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("jwk set", () => ValueTask.FromResult(JwkSetRoundTrip.Run())),
            ("jwt", () => JwtRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("jwt profiles", () => JwtProfilesRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("sd-jwt", () => SdJwtRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("sd-jwt vc", () => SdJwtVcRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("cose", () => CoseRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("cwt", () => CwtRoundTrip.RunAsync(provider, CancellationToken.None)),
            ("status lists", () => StatusListRoundTrip.RunAsync(provider, CancellationToken.None)),
        };

        var passed = true;
        foreach (var (name, runAsync) in roundTrips)
        {
            var holds = await runAsync();
            Console.WriteLine(holds ? $"{name}: ok" : $"{name}: FAILED");
            passed &= holds;
        }

        Console.WriteLine(passed ? "AOT smoke: PASSED" : "AOT smoke: FAILED");
        return passed ? 0 : 1;
    }
}
