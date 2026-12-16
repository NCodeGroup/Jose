// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues an ID token with an <c>at_hash</c> and a <c>c_hash</c>, signed with HS256, and validates it under the ID
/// token profile.
/// </summary>
// See ADR-1647.
internal static class IdTokenRoundTrip
{
    /// <summary>
    /// Issues and validates the ID token.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer and validator.</param>
    /// <param name="key">The symmetric key that signs and validates the token.</param>
    /// <param name="credentials">The signing credentials of <paramref name="key"/> with HS256.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the ID token validates under the profile with its nonce, maximum age and
    /// both token hashes required; otherwise, <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        SecretKey key,
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var jwtIssuer = services.GetRequiredService<IJwtIssuer>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var hashFunction = credentials.SignatureAlgorithm.GetTokenHashFunction(
            key,
            out var hashSizeBytes
        );
        var hashBuffer = new byte[hashSizeBytes];
        var now = TimeProvider.System.GetUtcNow();

        var token = await jwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = credentials,
                Issuer = "https://server.example.com",
                Audiences = ["s6BhdRkqt3"],
                IssuedAt = now,
                Expires = now.AddMinutes(5),
                ExtraPayloadClaims = new Dictionary<string, object>
                {
                    ["sub"] = "24400320",
                    ["nonce"] = "n-0S6_WzA2Mj",
                    ["auth_time"] = now.ToUnixTimeSeconds(),
                    ["at_hash"] = TokenHash.Compute(hashFunction, "access-token", hashBuffer),
                    ["c_hash"] = TokenHash.Compute(hashFunction, "authorization-code", hashBuffer),
                },
            },
            cancellationToken
        );

        var result = await validator.ValidateAsync(
            token,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([key])
                .ValidateIdToken("https://server.example.com", "s6BhdRkqt3", options =>
                {
                    options.Nonce = "n-0S6_WzA2Mj";
                    options.MaxAge = TimeSpan.FromMinutes(10);
                    options.AccessToken = "access-token";
                    options.RequireAccessTokenHash = true;
                    options.AuthorizationCode = "authorization-code";
                    options.RequireCodeHash = true;
                }),
            cancellationToken
        );
        return result.IsValid;
    }
}
