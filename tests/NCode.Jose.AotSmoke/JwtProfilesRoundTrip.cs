// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues a JWT access token and a JWT introspection response with the token profiles' builders, signed with HS256, and
/// validates each under its profile, then an ID token, a client assertion, a security event token, a logout token, a
/// request object and an authorization response under theirs.
/// </summary>
// See ADR-1647.
internal static class JwtProfilesRoundTrip
{
    /// <summary>
    /// Issues and validates the JWT access token and the JWT introspection response.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer and validator, the key factory and the
    /// algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when both tokens validate, the access token's scopes are the issued ones and the
    /// introspection response's <c>token_introspection</c> member is a JSON object that holds <c>active</c> as
    /// <see langword="true"/>, the ID token of <see cref="IdTokenRoundTrip"/> validates, the client assertion of
    /// <see cref="ClientAssertionRoundTrip"/> validates once, the security event token and the logout token of
    /// <see cref="SecurityEventTokenRoundTrip"/> validate, and the request object and the authorization response of
    /// <see cref="AuthorizationRoundTrip"/> validate; otherwise, <see langword="false"/>.</returns>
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
        var key = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-profiles" }, keyBytes);
        var credentials = new JoseSigningCredentials(key, hs256);
        var now = TimeProvider.System.GetUtcNow();

        var accessToken = await jwtIssuer.IssueAsync(
            new AccessTokenBuilder(
                credentials,
                "https://issuer.example",
                ["https://api.example"],
                "alice",
                "s6BhdRkqt3",
                "dbe39bf3a3ba4238",
                now,
                now.AddMinutes(5)
            )
            {
                Scopes = ["openid", "orders.read"],
                Roles = ["reader"],
            }.Build(),
            cancellationToken
        );
        var accessTokenResult = await validator.ValidateAsync(
            accessToken,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([key])
                .ValidateAccessToken("https://issuer.example", "https://api.example"),
            cancellationToken
        );
        if (
            !accessTokenResult.IsValid
            || accessTokenResult.DecodedJwt is not { } decodedAccessToken
            || decodedAccessToken.GetScopes() is not ["openid", "orders.read"]
        )
            return false;

        var introspectionResponse = await jwtIssuer.IssueAsync(
            new IntrospectionResponseBuilder(
                credentials,
                "https://issuer.example",
                ["https://api.example"],
                now,
                new Dictionary<string, object> { ["active"] = true, ["scope"] = "orders.read" }
            ).Build(),
            cancellationToken
        );
        var introspectionResult = await validator.ValidateAsync(
            introspectionResponse,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([key])
                .ValidateIntrospectionResponse("https://issuer.example", "https://api.example"),
            cancellationToken
        );
        if (
            !introspectionResult.IsValid
            || introspectionResult.DecodedJwt is not { } decodedResponse
        )
            return false;

        return decodedResponse.Payload.TryGetProperty(
                JoseClaimNames.Payload.TokenIntrospection,
                out var members
            )
            && members.ValueKind == JsonValueKind.Object
            && members.TryGetProperty("active", out var active)
            && active.ValueKind == JsonValueKind.True
            && await IdTokenRoundTrip.RunAsync(services, key, credentials, cancellationToken)
            && await ClientAssertionRoundTrip.RunAsync(services, cancellationToken)
            && await SecurityEventTokenRoundTrip.RunAsync(
                services,
                key,
                credentials,
                cancellationToken
            )
            && await AuthorizationRoundTrip.RunAsync(services, cancellationToken);
    }
}
