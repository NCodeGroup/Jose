// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Time;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Signs a claim set as a JWS with HS256 and verifies it back into a claim set.
/// </summary>
// See ADR-1647.
internal static class JwsRoundTrip
{
    /// <summary>
    /// Signs and verifies the JWS.
    /// </summary>
    /// <param name="services">The services that hold the JOSE serializer, the key factory and the algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the verified claims are the signed ones; otherwise,
    /// <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var serializer = services.GetRequiredService<IJoseSerializer>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            return false;

        var keyBytes = new byte[32];
        RandomNumberGenerator.Fill(keyBytes);
        var key = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var issuedAt = TimeProvider.System.GetUtcNowWithPrecisionInSeconds().ToUnixTimeSeconds();
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "alice",
            ["iat"] = issuedAt,
            ["scope"] = new List<object> { "read", "write" },
        };

        var encoder = serializer.CreateEncoder(
            new JoseSigningParameters(new JoseSigningCredentials(key, hs256))
        );
        var token = await encoder.EncodeAsync(claims, cancellationToken);
        var verified = await serializer.DeserializeAsync<Dictionary<string, object>>(
            token,
            key,
            cancellationToken
        );

        return verified is not null
            && verified["sub"] is "alice"
            && Convert.ToInt64(verified["iat"], CultureInfo.InvariantCulture) == issuedAt
            && verified["scope"] is List<object?> { Count: 2 } scope
            && scope[0] is "read"
            && scope[1] is "write";
    }
}
