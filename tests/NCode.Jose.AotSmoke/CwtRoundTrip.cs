// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues a CWT as a COSE_Sign1 signed with ES256 and validates it under an issuer, audience and lifetime policy.
/// </summary>
// See ADR-1647.
internal static class CwtRoundTrip
{
    /// <summary>
    /// Issues and validates the CWT.
    /// </summary>
    /// <param name="services">The services that hold the CWT issuer and validator and the key factory.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the token validates and its subject is the issued one; otherwise,
    /// <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var issuer = services.GetRequiredService<ICwtIssuer>();
        var validator = services.GetRequiredService<ICwtValidator>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-cwt" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-cwt" },
            ecdsa
        );

        var now = TimeProvider.System.GetUtcNow();
        var token = await issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256),
                Issuer = "coap://as.example.com",
                Subject = "erikw",
                Audiences = ["coap://light.example.com"],
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(5),
            },
            cancellationToken
        );

        var result = await validator.ValidateAsync(
            token,
            new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidationKeys = [verificationKey],
                ValidIssuers = ["coap://as.example.com"],
                ValidAudiences = ["coap://light.example.com"],
            },
            cancellationToken
        );
        return result.IsValid && result.Claims?.Subject == "erikw";
    }
}
