// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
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
/// Creates a <c>private_key_jwt</c> client assertion signed with ES256 and validates it under the client assertion
/// profile with the replay requirement, twice.
/// </summary>
// See ADR-1647.
internal static class ClientAssertionRoundTrip
{
    /// <summary>
    /// Creates the client assertion and validates it twice.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer and validator, the key factory and the
    /// algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the assertion validates the first time and the replay requirement refuses
    /// it the second time; otherwise, <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var jwtIssuer = services.GetRequiredService<IJwtIssuer>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            return false;

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privateKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "client-key" }, ecdsa);
        var publicKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "client-key" },
            ecdsa
        );
        var credentials = new JoseSigningCredentials(privateKey, es256);
        var now = TimeProvider.System.GetUtcNow();

        var builder = new ClientAssertionBuilder(
            credentials,
            "s6BhdRkqt3",
            "https://server.example.com",
            now
        );
        var assertion = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);

        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseValidationKeys([publicKey])
            .ValidateClientAssertion("s6BhdRkqt3", "https://server.example.com", static options =>
                options.AllowUntypedToken = false
            )
            .ValidateTokenReplay();

        var first = await validator.ValidateAsync(assertion, parameters, cancellationToken);
        var second = await validator.ValidateAsync(assertion, parameters, cancellationToken);
        return first.IsValid && second.FailureCode == JwtValidationFailureCodes.TokenReplayed;
    }
}
