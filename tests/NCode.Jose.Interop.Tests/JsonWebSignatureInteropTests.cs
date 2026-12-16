// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using NCode.Secrets.KeyMaterial;
using Xunit;

namespace NCode.Jose.Interop.Tests;

/// <summary>
/// Proves that a signed JWT NCode.Jwt issues validates in Microsoft.IdentityModel's <c>JsonWebTokenHandler</c>, and
/// one <c>JsonWebTokenHandler</c> issues validates in NCode.Jwt, for each JWS algorithm both support.
/// </summary>
public sealed class JsonWebSignatureInteropTests : IAsyncLifetime
{
    /// <summary>
    /// Gets the services of NCode.Secrets, NCode.Jose and NCode.Jwt.
    /// </summary>
    private ServiceProvider Services { get; } = InteropTokens.CreateServices();

    /// <summary>
    /// Gets the factory of NCode.Secrets keys.
    /// </summary>
    private ISecretKeyFactory KeyFactory => Services.GetRequiredService<ISecretKeyFactory>();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await Services.DisposeAsync();

    #region ValidateAsync Tests

    [Theory]
    [InlineData("RS256", "RSA")]
    [InlineData("PS256", "RSA")]
    [InlineData("ES256", "P-256")]
    [InlineData("ES384", "P-384")]
    public async Task ValidateAsync_WhenJsonWebTokenHandlerSigned_ReadsTheSubject(
        string algorithm,
        string kind
    )
    {
        using var pair = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecurityKey(pair, "sig-1");
        var token = InteropTokens.CreateToken(new SigningCredentials(signingKey, algorithm), null);
        var validationKey = InteropKeys.ToPublicSecretKey(KeyFactory, pair, "sig-1");
        var parameters = InteropTokens.CreateValidationParameters(algorithm, validationKey);

        var subject = await InteropTokens.ValidateAsync(
            Services,
            token,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(InteropTokens.Subject, subject);
    }

    #endregion

    #region EncodeAsync Tests

    [Theory]
    [InlineData("RS256", "RSA")]
    [InlineData("PS256", "RSA")]
    [InlineData("ES256", "P-256")]
    [InlineData("ES384", "P-384")]
    public async Task EncodeAsync_WhenJsonWebTokenHandlerValidates_ReadsTheSubject(
        string algorithm,
        string kind
    )
    {
        using var pair = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecretKey(KeyFactory, pair, "sig-1");
        var credentials = InteropTokens.CreateSigningCredentials(Services, signingKey, algorithm);
        var token = await InteropTokens.EncodeAsync(
            Services,
            credentials,
            null,
            CancellationToken.None
        );
        using var publicKey = InteropKeys.CreatePublic(pair);
        var validationKey = InteropKeys.ToSecurityKey(publicKey, "sig-1");
        var parameters = InteropTokens.CreateTokenValidationParameters(validationKey);
        parameters.ValidAlgorithms = [algorithm];

        var subject = await InteropTokens.ValidateTokenAsync(
            token,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(InteropTokens.Subject, subject);
    }

    #endregion
}
