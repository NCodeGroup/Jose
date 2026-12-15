// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using Xunit;

namespace NCode.Jose.Interop.Tests;

/// <summary>
/// Proves that a Nested JWT, signed with <c>RS256</c> and then encrypted, that NCode.Jwt issues validates in
/// Microsoft.IdentityModel's <c>JsonWebTokenHandler</c>, and one <c>JsonWebTokenHandler</c> issues validates in
/// NCode.Jwt, for each key management and content encryption algorithm both support.
/// </summary>
public sealed class JsonWebEncryptionInteropTests : IAsyncLifetime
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

    /// <summary>
    /// Creates NCode.Jose encryption credentials of a registered key management and content encryption algorithm.
    /// </summary>
    /// <param name="key">The recipient's key to encrypt to.</param>
    /// <param name="keyManagement">The JWE <c>alg</c>, such as <c>RSA-OAEP</c>.</param>
    /// <param name="contentEncryption">The JWE <c>enc</c>, such as <c>A128CBC-HS256</c>.</param>
    /// <returns>The encryption credentials.</returns>
    private JoseEncryptionCredentials CreateEncryptionCredentials(
        SecretKey key,
        string keyManagement,
        string contentEncryption
    )
    {
        var algorithms = Services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetKeyManagementAlgorithm(keyManagement, out var management));
        Assert.True(
            algorithms.TryGetAuthenticatedEncryptionAlgorithm(contentEncryption, out var encryption)
        );
        return new JoseEncryptionCredentials(key, management, encryption);
    }

    /// <summary>
    /// Creates the encrypting credentials with which <see cref="JsonWebTokenHandler"/> encrypts to a recipient.
    /// Under the <c>Switch.Microsoft.IdentityModel.UseRfcDefinitionOfEpkAndKid</c> switch that the project file sets,
    /// the handler writes the <c>kid</c> of <see cref="EncryptingCredentials.KeyExchangePublicKey"/>, the recipient's
    /// key, and for ECDH-ES the public key of <see cref="EncryptingCredentials.Key"/> as the <c>epk</c>, so that key is
    /// a new key pair on the recipient's curve, and for RSA the recipient's key itself.
    /// </summary>
    /// <param name="recipient">The recipient's key pair.</param>
    /// <param name="keyManagement">The JWE <c>alg</c>.</param>
    /// <param name="contentEncryption">The JWE <c>enc</c>.</param>
    /// <returns>The encrypting credentials.</returns>
    private static EncryptingCredentials CreateEncryptingCredentials(
        AsymmetricAlgorithm recipient,
        string keyManagement,
        string contentEncryption
    )
    {
        var recipientKey = InteropKeys.ToPublicSecurityKey(recipient, "enc-1");
        SecurityKey key = recipient is ECDsa ecdsa
            ? new ECDsaSecurityKey(ECDsa.Create(ecdsa.ExportParameters(false).Curve))
            : recipientKey;
        return new EncryptingCredentials(key, keyManagement, contentEncryption)
        {
            KeyExchangePublicKey = recipientKey,
        };
    }

    #region ValidateAsync Tests

    [Theory]
    [InlineData("RSA-OAEP", "RSA", "A128CBC-HS256")]
    [InlineData("ECDH-ES+A128KW", "P-256", "A128CBC-HS256")]
    [InlineData("ECDH-ES+A128KW", "P-384", "A128CBC-HS256")]
    public async Task ValidateAsync_WhenJsonWebTokenHandlerEncrypted_ReadsTheSubject(
        string keyManagement,
        string kind,
        string contentEncryption
    )
    {
        using var signer = InteropKeys.Create("RSA");
        using var recipient = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecurityKey(signer, "sig-1");
        var signing = new SigningCredentials(signingKey, "RS256");
        var encrypting = CreateEncryptingCredentials(recipient, keyManagement, contentEncryption);
        var token = InteropTokens.CreateToken(signing, encrypting);
        var validationKey = InteropKeys.ToPublicSecretKey(KeyFactory, signer, "sig-1");
        var parameters = InteropTokens.CreateValidationParameters("RS256", validationKey);
        parameters.DecryptionKeys = [InteropKeys.ToSecretKey(KeyFactory, recipient, "enc-1")];
        parameters.ValidKeyManagementAlgorithms = [keyManagement];
        parameters.ValidContentEncryptionAlgorithms = [contentEncryption];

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
    [InlineData("RSA-OAEP", "RSA", "A128CBC-HS256")]
    [InlineData("RSA-OAEP", "RSA", "A256GCM")]
    [InlineData("ECDH-ES+A128KW", "P-256", "A128CBC-HS256")]
    [InlineData("ECDH-ES+A128KW", "P-256", "A256GCM")]
    [InlineData("ECDH-ES+A128KW", "P-384", "A128CBC-HS256")]
    [InlineData("ECDH-ES+A128KW", "P-384", "A256GCM")]
    public async Task EncodeAsync_WhenJsonWebTokenHandlerDecrypts_ReadsTheSubject(
        string keyManagement,
        string kind,
        string contentEncryption
    )
    {
        using var signer = InteropKeys.Create("RSA");
        using var recipient = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecretKey(KeyFactory, signer, "sig-1");
        var signing = InteropTokens.CreateSigningCredentials(Services, signingKey, "RS256");
        var recipientKey = InteropKeys.ToPublicSecretKey(KeyFactory, recipient, "enc-1");
        var encryption = CreateEncryptionCredentials(
            recipientKey,
            keyManagement,
            contentEncryption
        );
        var token = await InteropTokens.EncodeAsync(
            Services,
            signing,
            encryption,
            CancellationToken.None
        );
        var header = new JsonWebToken(token);
        Assert.Equal((keyManagement, contentEncryption), (header.Alg, header.Enc));
        var signatureKey = InteropKeys.ToPublicSecurityKey(signer, "sig-1");
        var parameters = InteropTokens.CreateTokenValidationParameters(signatureKey);
        parameters.TokenDecryptionKey = InteropKeys.ToSecurityKey(recipient, "enc-1");

        var subject = await InteropTokens.ValidateTokenAsync(
            token,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(InteropTokens.Subject, subject);
    }

    #endregion
}
