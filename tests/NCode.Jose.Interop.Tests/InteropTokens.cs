// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.Keys;
using Xunit;

namespace NCode.Jose.Interop.Tests;

/// <summary>
/// Issues and validates the interop tests' tokens with NCode.Jwt and with Microsoft.IdentityModel's
/// <see cref="JsonWebTokenHandler"/>, under one issuer, audience, subject and five-minute lifetime.
/// </summary>
internal static class InteropTokens
{
    /// <summary>
    /// The <c>iss</c> of every token.
    /// </summary>
    public const string Issuer = "https://issuer.example";

    /// <summary>
    /// The <c>aud</c> of every token.
    /// </summary>
    public const string Audience = "https://api.example";

    /// <summary>
    /// The <c>sub</c> of every token.
    /// </summary>
    public const string Subject = "alice";

    /// <summary>
    /// Builds the services of NCode.Secrets, NCode.Jose and NCode.Jwt.
    /// </summary>
    /// <returns>The service provider, which the caller disposes.</returns>
    public static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Creates NCode.Jose signing credentials of a registered signature algorithm.
    /// </summary>
    /// <param name="services">The services that hold the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="algorithm">The JWS <c>alg</c>, such as <c>RS256</c>.</param>
    /// <returns>The signing credentials.</returns>
    public static JoseSigningCredentials CreateSigningCredentials(
        IServiceProvider services,
        SecretKey key,
        string algorithm
    )
    {
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(algorithm, out var signatureAlgorithm));
        return new JoseSigningCredentials(key, signatureAlgorithm);
    }

    /// <summary>
    /// Encodes a token with NCode.Jwt: signed, and also encrypted when encryption credentials are given.
    /// </summary>
    /// <param name="services">The services that hold the encoder.</param>
    /// <param name="signingCredentials">The credentials to sign with.</param>
    /// <param name="encryptionCredentials">The credentials to encrypt with, or <c>null</c> for a JWS.</param>
    /// <param name="cancellationToken">The token that cancels the encoding.</param>
    /// <returns>The compact token.</returns>
    public static ValueTask<string> EncodeAsync(
        IServiceProvider services,
        JoseSigningCredentials signingCredentials,
        JoseEncryptionCredentials? encryptionCredentials,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = signingCredentials,
            EncryptionCredentials = encryptionCredentials,
            Issuer = Issuer,
            Audience = Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            SubjectClaims = [new Claim(JoseClaimNames.Payload.Sub, Subject)],
        };
        return services
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Creates NCode.Jwt validation parameters that accept one signature algorithm and key, the issuer, the audience
    /// and the token's lifetime.
    /// </summary>
    /// <param name="algorithm">The JWS <c>alg</c> the token must carry.</param>
    /// <param name="validationKey">The key that verifies the signature.</param>
    /// <returns>The validation parameters.</returns>
    public static JwtValidationParameters CreateValidationParameters(
        string algorithm,
        SecretKey validationKey
    ) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = [algorithm] }
            .UseValidationKeys([validationKey])
            .ValidateIssuer(Issuer)
            .ValidateAudience(Audience)
            .ValidateTokenLifeTime();

    /// <summary>
    /// Validates a token with NCode.Jwt, asserts that it is valid and reads its subject.
    /// </summary>
    /// <param name="services">The services that hold the validator.</param>
    /// <param name="token">The compact token.</param>
    /// <param name="parameters">The validation parameters.</param>
    /// <param name="cancellationToken">The token that cancels the validation.</param>
    /// <returns>The token's <c>sub</c>, or <c>null</c> when it has none.</returns>
    public static async ValueTask<string?> ValidateAsync(
        IServiceProvider services,
        string token,
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var validator = services.GetRequiredService<IJwtValidator>();
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        Assert.True(result.IsValid, result.Exception?.Message);
        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        return identity.FindFirst(JoseClaimNames.Payload.Sub)?.Value;
    }

    /// <summary>
    /// Creates a token with Microsoft.IdentityModel's <see cref="JsonWebTokenHandler"/>: signed, and also encrypted
    /// when encrypting credentials are given.
    /// </summary>
    /// <param name="signingCredentials">The credentials to sign with.</param>
    /// <param name="encryptingCredentials">The credentials to encrypt with, or <c>null</c> for a JWS.</param>
    /// <returns>The compact token.</returns>
    public static string CreateToken(
        SigningCredentials signingCredentials,
        EncryptingCredentials? encryptingCredentials
    )
    {
        var now = TimeProvider.System.GetUtcNow().UtcDateTime;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            Claims = new Dictionary<string, object> { [JoseClaimNames.Payload.Sub] = Subject },
            SigningCredentials = signingCredentials,
            EncryptingCredentials = encryptingCredentials,
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    /// <summary>
    /// Creates Microsoft.IdentityModel validation parameters that accept one signing key, the issuer and the
    /// audience; the handler checks the token's lifetime by default.
    /// </summary>
    /// <param name="signingKey">The key that verifies the signature.</param>
    /// <returns>The validation parameters.</returns>
    public static TokenValidationParameters CreateTokenValidationParameters(
        SecurityKey signingKey
    ) =>
        new()
        {
            ValidIssuer = Issuer,
            ValidAudience = Audience,
            IssuerSigningKey = signingKey,
        };

    /// <summary>
    /// Validates a token with Microsoft.IdentityModel's <see cref="JsonWebTokenHandler"/>, asserts that it is valid
    /// and reads its subject.
    /// </summary>
    /// <param name="token">The compact token.</param>
    /// <param name="parameters">The validation parameters.</param>
    /// <param name="cancellationToken">The token that cancels the wait for the validation.</param>
    /// <returns>The token's <c>sub</c>, or <c>null</c> when it has none.</returns>
    public static async ValueTask<string?> ValidateTokenAsync(
        string token,
        TokenValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var validation = new JsonWebTokenHandler().ValidateTokenAsync(token, parameters);
        var result = await validation.WaitAsync(cancellationToken);
        Assert.True(result.IsValid, result.Exception?.Message);
        return result.Claims.TryGetValue(JoseClaimNames.Payload.Sub, out var subject)
            ? subject as string
            : null;
    }
}
