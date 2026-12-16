// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues a JWT signed with HS256 and validates it under an issuer, audience, type and lifetime policy.
/// </summary>
// See ADR-1647.
internal static class JwtRoundTrip
{
    /// <summary>
    /// Issues and validates the JWT.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer and validator, the key factory and the
    /// algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the token validates and its claims are the issued ones; otherwise,
    /// <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var jwtIssuer = services.GetRequiredService<IJwtIssuer>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            return false;

        var keyBytes = new byte[32];
        RandomNumberGenerator.Fill(keyBytes);
        var key = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-jwt" }, keyBytes);
        var now = TimeProvider.System.GetUtcNow();
        var token = await jwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(key, hs256),
                Issuer = "https://issuer.example",
                Audiences = ["https://api.example"],
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims = [new Claim("sub", "alice"), new Claim("scope", "orders.read")],
            },
            cancellationToken
        );

        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenType(JoseTokenTypes.Jwt)
            .ValidateTokenLifetime();
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        if (!result.IsValid)
            return false;

        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        return identity.FindFirst("sub")?.Value == "alice"
            && identity.FindFirst("scope")?.Value == "orders.read";
    }
}
