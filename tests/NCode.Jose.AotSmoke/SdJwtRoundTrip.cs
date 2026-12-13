// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues an SD-JWT with two disclosable claims and a holder key, presents one of them with a Key Binding JWT, and
/// verifies the presentation (ADR-1647).
/// </summary>
internal static class SdJwtRoundTrip
{
    /// <summary>
    /// Issues, presents and verifies the SD-JWT.
    /// </summary>
    /// <param name="services">The services that hold the SD-JWT issuer, holder and verifier, the key factory, the
    /// algorithms and the JSON Web Key projections.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the presentation verifies with only the presented claim disclosed;
    /// otherwise, <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        var projections = services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            return false;

        using var issuerEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var holderEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "issuer" }, issuerEcdsa);
        var holderKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "holder" }, holderEcdsa);
        if (!projections.TryGet(holderKey.KeyType, out var projection))
            return false;

        var holderJwk = projection.ExportPublicKey(holderKey);
        if (holderJwk is null)
            return false;

        var sdJwt = await services
            .GetRequiredService<ISdJwtIssuer>()
            .IssueAsync(
                new SdJwtIssuanceOptions
                {
                    SigningCredentials = new JoseSigningCredentials(issuerKey, es256),
                    Claims = JsonElement.Parse(
                        """{"iss":"https://issuer.example","given_name":"Alice","birthdate":"1990-04-01"}"""
                    ),
                    DisclosablePaths = ["/given_name", "/birthdate"],
                    HolderKey = holderJwk,
                },
                cancellationToken
            );

        var keyBinding = new SdJwtKeyBindingOptions
        {
            SigningCredentials = new JoseSigningCredentials(holderKey, es256),
            Audience = "https://verifier.example",
            Nonce = "n-0S6_WzA2Mj",
        };
        var presentation = await services
            .GetRequiredService<ISdJwtHolder>()
            .CreatePresentationAsync(
                new SdJwtPresentationOptions
                {
                    SdJwt = sdJwt,
                    Disclosures = [.. sdJwt.Disclosures.Where(d => d.ClaimName == "birthdate")],
                    KeyBinding = keyBinding,
                },
                cancellationToken
            );

        var result = await services
            .GetRequiredService<ISdJwtVerifier>()
            .VerifyAsync(
                presentation,
                new SdJwtVerificationParameters
                {
                    IssuerJwtParameters = new JwtValidationParameters
                    {
                        ValidSignatureAlgorithms = ["ES256"],
                    }
                        .UseValidationKeys([issuerKey])
                        .ValidateIssuer("https://issuer.example"),
                    KeyBinding = new SdJwtKeyBindingRequirement
                    {
                        Audience = "https://verifier.example",
                        Nonce = "n-0S6_WzA2Mj",
                        ValidSignatureAlgorithms = ["ES256"],
                        MaxAge = TimeSpan.FromMinutes(5),
                    },
                },
                cancellationToken
            );

        return result.IsValid
            && result.Claims.GetProperty("birthdate").GetString() == "1990-04-01"
            && !result.Claims.TryGetProperty("given_name", out _);
    }
}
