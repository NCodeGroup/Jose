// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using NCode.Jose.Algorithms;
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
    [InlineData(AlgorithmCodes.DigitalSignature.RsaSha256, InteropKeys.RsaKind)]
    [InlineData(AlgorithmCodes.DigitalSignature.RsaSsaPssSha256, InteropKeys.RsaKind)]
    [InlineData(AlgorithmCodes.DigitalSignature.EcdsaSha256, InteropKeys.P256Kind)]
    [InlineData(AlgorithmCodes.DigitalSignature.EcdsaSha384, InteropKeys.P384Kind)]
    public async Task ValidateAsync_WhenJsonWebTokenHandlerSigned_ReadsTheSubject(
        string algorithm,
        string kind
    )
    {
        using var pair = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecurityKey(pair, InteropKeys.SigningKeyId);
        var token = InteropTokens.CreateToken(new SigningCredentials(signingKey, algorithm), null);
        var validationKey = InteropKeys.ToPublicSecretKey(
            KeyFactory,
            pair,
            InteropKeys.SigningKeyId
        );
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
    [InlineData(AlgorithmCodes.DigitalSignature.RsaSha256, InteropKeys.RsaKind)]
    [InlineData(AlgorithmCodes.DigitalSignature.RsaSsaPssSha256, InteropKeys.RsaKind)]
    [InlineData(AlgorithmCodes.DigitalSignature.EcdsaSha256, InteropKeys.P256Kind)]
    [InlineData(AlgorithmCodes.DigitalSignature.EcdsaSha384, InteropKeys.P384Kind)]
    public async Task EncodeAsync_WhenJsonWebTokenHandlerValidates_ReadsTheSubject(
        string algorithm,
        string kind
    )
    {
        using var pair = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecretKey(KeyFactory, pair, InteropKeys.SigningKeyId);
        var credentials = InteropTokens.CreateSigningCredentials(Services, signingKey, algorithm);
        var token = await InteropTokens.EncodeAsync(
            Services,
            credentials,
            null,
            CancellationToken.None
        );
        using var publicKey = InteropKeys.CreatePublic(pair);
        var validationKey = InteropKeys.ToSecurityKey(publicKey, InteropKeys.SigningKeyId);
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
