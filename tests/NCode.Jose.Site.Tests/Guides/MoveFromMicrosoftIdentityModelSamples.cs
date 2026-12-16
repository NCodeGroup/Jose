// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

/// <summary>
/// The samples of the guide to moving from Microsoft.IdentityModel and JwtBearer.
/// </summary>
public class MoveFromMicrosoftIdentityModelSamples
{
    /// <summary>
    /// The <c>iss</c> of the tokens the samples issue.
    /// </summary>
    private const string Issuer = "https://issuer.example";

    /// <summary>
    /// The <c>aud</c> of the tokens the samples issue.
    /// </summary>
    private const string Audience = "https://api.example";

    /// <summary>
    /// The <c>kid</c> of the issuer's key.
    /// </summary>
    private const string KeyId = "rsa-1";

    /// <summary>
    /// The signature algorithm of the tokens the samples issue.
    /// </summary>
    private const string Algorithm = "RS256";

    /// <summary>
    /// The <c>sub</c> of the tokens the samples issue.
    /// </summary>
    private const string Subject = "alice";

    /// <summary>
    /// The <c>role</c> of the tokens the samples issue.
    /// </summary>
    private const string Role = "admin";

    /// <summary>
    /// Builds the services of NCode.Secrets, NCode.Jose and NCode.Jwt.
    /// </summary>
    /// <returns>The service provider, which the caller disposes.</returns>
    private static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Creates the issuer's RSA key, whose <c>kid</c> is <see cref="KeyId"/>.
    /// </summary>
    /// <param name="services">The services that hold the key factory.</param>
    /// <returns>The key.</returns>
    private static SecretKey CreateKey(IServiceProvider services)
    {
        using var rsa = RSA.Create(2048);
        return services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateRsa(new KeyMetadata { KeyId = KeyId }, rsa);
    }

    /// <summary>
    /// Issues a token signed with <see cref="Algorithm"/>, whose <c>sub</c> is <see cref="Subject"/> and whose
    /// <c>role</c> is <see cref="Role"/>, with the issuer's default lifetime.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="cancellationToken">The token that cancels the issuance.</param>
    /// <returns>The compact token.</returns>
    private static ValueTask<string> IssueAsync(
        IServiceProvider services,
        SecretKey key,
        CancellationToken cancellationToken
    )
    {
        var algorithms = services
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm(Algorithm, out var algorithm))
            Assert.Fail($"{Algorithm} is not registered.");

        return services
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
                {
                    SigningCredentials = new JoseSigningCredentials(key, algorithm),
                    Issuer = Issuer,
                    Audiences = [Audience],
                    SubjectClaims =
                    [
                        new Claim(JoseClaimNames.Payload.Sub, Subject),
                        new Claim("role", Role),
                    ],
                },
                cancellationToken
            );
    }

    [Fact]
    public async Task SiteMoveIssueSample_Runs()
    {
        await using var provider = CreateServices();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteMoveIssue
        using var rsa = RSA.Create(2048);
        var key = keyFactory.CreateRsa(new KeyMetadata { KeyId = "rsa-1" }, rsa);
        if (!algorithms.TryGetSignatureAlgorithm("RS256", out var rs256))
            throw new InvalidOperationException("RS256 is not registered.");

        var token = await jwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(key, rs256),
                Issuer = "https://issuer.example",
                Audiences = ["https://api.example"],
                SubjectClaims = [new Claim("sub", "alice")],
            },
            cancellationToken
        );
        // end-snippet

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [Algorithm],
        }
            .UseValidationKeys([key])
            .ValidateIssuer(Issuer)
            .ValidateAudience(Audience)
            .ValidateTokenLifetime();
        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, parameters, cancellationToken);

        Assert.True(result.IsValid, result.FailureReason);
        var decoded = result.DecodedJwt;
        Assert.NotNull(decoded);
        var header = decoded.Header;
        Assert.Equal(KeyId, header.GetProperty(JoseClaimNames.Header.Kid).GetString());
        var issuedAt = decoded.Payload.GetProperty(JoseClaimNames.Payload.Iat).GetInt64();
        var expires = decoded.Payload.GetProperty(JoseClaimNames.Payload.Exp).GetInt64();
        Assert.Equal(issuedAt + 3600, expires);
    }

    [Fact]
    public async Task SiteMoveValidateSample_Runs()
    {
        await using var provider = CreateServices();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var issuerKey = CreateKey(provider);
        var cancellationToken = CancellationToken.None;
        var token = await IssueAsync(provider, issuerKey, cancellationToken);

        // begin-snippet: SiteMoveValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["RS256"],
            ClockSkew = TimeSpan.FromMinutes(5),
        }
            .UseValidationKeys([issuerKey])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenLifetime();

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var identity = result.IsValid
            ? await result.GetClaimsIdentityAsync(cancellationToken)
            : null;
        // end-snippet

        Assert.True(result.IsValid, result.FailureReason);
        Assert.NotNull(identity);
        Assert.Equal(Subject, identity.FindFirst(JoseClaimNames.Payload.Sub)?.Value);
    }
}
