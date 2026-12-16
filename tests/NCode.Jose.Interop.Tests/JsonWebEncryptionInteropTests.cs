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
    /// Creates the ephemeral key pair with which <see cref="JsonWebTokenHandler"/> encrypts to a recipient under
    /// ECDH-ES: a new key pair on the recipient's curve, or <c>null</c> for an RSA recipient, which takes none.
    /// </summary>
    /// <param name="recipient">The recipient's key pair.</param>
    /// <returns>The new key pair, which the caller disposes, or <c>null</c>.</returns>
    private static ECDsa? CreateEphemeralKey(AsymmetricAlgorithm recipient) =>
        recipient is ECDsa ecdsa ? ECDsa.Create(ecdsa.ExportParameters(false).Curve) : null;

    /// <summary>
    /// Creates the encrypting credentials with which <see cref="JsonWebTokenHandler"/> encrypts to a recipient.
    /// Under the <c>Switch.Microsoft.IdentityModel.UseRfcDefinitionOfEpkAndKid</c> switch that the project file sets,
    /// the handler writes the <c>kid</c> of <see cref="EncryptingCredentials.KeyExchangePublicKey"/>, the recipient's
    /// key, and for ECDH-ES the public key of <see cref="EncryptingCredentials.Key"/> as the <c>epk</c>, so that key is
    /// the ephemeral key pair, and for RSA the recipient's key itself. The credentials never dispose either key pair,
    /// which the caller keeps and disposes.
    /// </summary>
    /// <param name="recipient">The recipient's public key, from <see cref="InteropKeys.CreatePublic"/>.</param>
    /// <param name="ephemeralKey">
    /// The ephemeral key pair from <see cref="CreateEphemeralKey"/>, or <c>null</c> for an RSA recipient.
    /// </param>
    /// <param name="keyManagement">The JWE <c>alg</c>.</param>
    /// <param name="contentEncryption">The JWE <c>enc</c>.</param>
    /// <returns>The encrypting credentials.</returns>
    private static EncryptingCredentials CreateEncryptingCredentials(
        AsymmetricAlgorithm recipient,
        ECDsa? ephemeralKey,
        string keyManagement,
        string contentEncryption
    )
    {
        var recipientKey = InteropKeys.ToSecurityKey(recipient, InteropKeys.EncryptionKeyId);
        SecurityKey key = ephemeralKey is null ? recipientKey : new ECDsaSecurityKey(ephemeralKey);
        return new EncryptingCredentials(key, keyManagement, contentEncryption)
        {
            KeyExchangePublicKey = recipientKey,
        };
    }

    /// <summary>
    /// Encodes a Nested JWT with NCode.Jwt: signed with <c>RS256</c> by the signer's key pair and then encrypted to the
    /// recipient's public key.
    /// </summary>
    /// <param name="signer">The signer's key pair.</param>
    /// <param name="recipient">The recipient's key pair.</param>
    /// <param name="keyManagement">The JWE <c>alg</c>.</param>
    /// <param name="contentEncryption">The JWE <c>enc</c>.</param>
    /// <param name="cancellationToken">The token that cancels the encoding.</param>
    /// <returns>The compact token.</returns>
    private ValueTask<string> EncodeNestedAsync(
        AsymmetricAlgorithm signer,
        AsymmetricAlgorithm recipient,
        string keyManagement,
        string contentEncryption,
        CancellationToken cancellationToken
    )
    {
        var signingKey = InteropKeys.ToSecretKey(KeyFactory, signer, InteropKeys.SigningKeyId);
        var signing = InteropTokens.CreateSigningCredentials(
            Services,
            signingKey,
            AlgorithmCodes.DigitalSignature.RsaSha256
        );
        var recipientKey = InteropKeys.ToPublicSecretKey(
            KeyFactory,
            recipient,
            InteropKeys.EncryptionKeyId
        );
        var encryption = CreateEncryptionCredentials(
            recipientKey,
            keyManagement,
            contentEncryption
        );
        return InteropTokens.EncodeAsync(Services, signing, encryption, cancellationToken);
    }

    /// <summary>
    /// Encodes a Nested JWT with NCode.Jwt, as <see cref="EncodeNestedAsync"/> does, to a new recipient's key pair of
    /// a kind, and validates it with Microsoft.IdentityModel's <see cref="JsonWebTokenHandler"/>, which decrypts it with
    /// the recipient's private key.
    /// </summary>
    /// <param name="keyManagement">The JWE <c>alg</c>.</param>
    /// <param name="kind">The kind of the recipient's key pair.</param>
    /// <param name="contentEncryption">The JWE <c>enc</c>.</param>
    /// <param name="cancellationToken">The token that cancels the encoding and the validation.</param>
    /// <returns>The token's <c>sub</c> that <see cref="JsonWebTokenHandler"/> reads, or <c>null</c>.</returns>
    private async ValueTask<string?> EncodeAndValidateTokenAsync(
        string keyManagement,
        string kind,
        string contentEncryption,
        CancellationToken cancellationToken
    )
    {
        using var signer = InteropKeys.Create(InteropKeys.RsaKind);
        using var recipient = InteropKeys.Create(kind);
        var token = await EncodeNestedAsync(
            signer,
            recipient,
            keyManagement,
            contentEncryption,
            cancellationToken
        );
        using var signerPublicKey = InteropKeys.CreatePublic(signer);
        var signatureKey = InteropKeys.ToSecurityKey(signerPublicKey, InteropKeys.SigningKeyId);
        var parameters = InteropTokens.CreateTokenValidationParameters(signatureKey);
        parameters.TokenDecryptionKey = InteropKeys.ToSecurityKey(
            recipient,
            InteropKeys.EncryptionKeyId
        );
        return await InteropTokens.ValidateTokenAsync(token, parameters, cancellationToken);
    }

    #region ValidateAsync Tests

    [Theory]
    [InlineData(
        AlgorithmCodes.KeyManagement.RsaOaep,
        InteropKeys.RsaKind,
        AlgorithmCodes.AuthenticatedEncryption.Aes128CbcHmacSha256
    )]
    [InlineData(
        AlgorithmCodes.KeyManagement.EcdhEsAes128,
        InteropKeys.P256Kind,
        AlgorithmCodes.AuthenticatedEncryption.Aes128CbcHmacSha256
    )]
    [InlineData(
        AlgorithmCodes.KeyManagement.EcdhEsAes128,
        InteropKeys.P384Kind,
        AlgorithmCodes.AuthenticatedEncryption.Aes128CbcHmacSha256
    )]
    public async Task ValidateAsync_WhenJsonWebTokenHandlerEncrypted_ReadsTheSubject(
        string keyManagement,
        string kind,
        string contentEncryption
    )
    {
        using var signer = InteropKeys.Create(InteropKeys.RsaKind);
        using var recipient = InteropKeys.Create(kind);
        var signingKey = InteropKeys.ToSecurityKey(signer, InteropKeys.SigningKeyId);
        var signing = new SigningCredentials(signingKey, AlgorithmCodes.DigitalSignature.RsaSha256);
        using var recipientPublicKey = InteropKeys.CreatePublic(recipient);
        using var ephemeralKey = CreateEphemeralKey(recipient);
        var encrypting = CreateEncryptingCredentials(
            recipientPublicKey,
            ephemeralKey,
            keyManagement,
            contentEncryption
        );
        var token = InteropTokens.CreateToken(signing, encrypting);
        var validationKey = InteropKeys.ToPublicSecretKey(
            KeyFactory,
            signer,
            InteropKeys.SigningKeyId
        );
        var parameters = InteropTokens.CreateValidationParameters(
            AlgorithmCodes.DigitalSignature.RsaSha256,
            validationKey
        );
        parameters.DecryptionKeys =
        [
            InteropKeys.ToSecretKey(KeyFactory, recipient, InteropKeys.EncryptionKeyId),
        ];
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

    /// <summary>
    /// Gets the cases of a Nested JWT that NCode.Jwt encrypts with <c>A128CBC-HS256</c> for Microsoft.IdentityModel:
    /// the JWE <c>alg</c>, the kind of the recipient's key pair and the JWE <c>enc</c>.
    /// </summary>
    public static TheoryData<string, string, string> AesCbcEncodeCases { get; } =
        new()
        {
            {
                AlgorithmCodes.KeyManagement.RsaOaep,
                InteropKeys.RsaKind,
                AlgorithmCodes.AuthenticatedEncryption.Aes128CbcHmacSha256
            },
            {
                AlgorithmCodes.KeyManagement.EcdhEsAes128,
                InteropKeys.P256Kind,
                AlgorithmCodes.AuthenticatedEncryption.Aes128CbcHmacSha256
            },
            {
                AlgorithmCodes.KeyManagement.EcdhEsAes128,
                InteropKeys.P384Kind,
                AlgorithmCodes.AuthenticatedEncryption.Aes128CbcHmacSha256
            },
        };

    /// <summary>
    /// Gets the cases of a Nested JWT that NCode.Jwt encrypts with <c>A256GCM</c> for Microsoft.IdentityModel, in the
    /// shape of <see cref="AesCbcEncodeCases"/>. Microsoft.IdentityModel 8.25.0 decrypts AES-GCM content only through
    /// the Windows CNG library, <c>BCrypt.dll</c>, so <see cref="JsonWebTokenHandler"/> decrypts these cases only on
    /// Windows.
    /// </summary>
    public static TheoryData<string, string, string> AesGcmEncodeCases { get; } =
        new()
        {
            {
                AlgorithmCodes.KeyManagement.RsaOaep,
                InteropKeys.RsaKind,
                AlgorithmCodes.AuthenticatedEncryption.Aes256Gcm
            },
            {
                AlgorithmCodes.KeyManagement.EcdhEsAes128,
                InteropKeys.P256Kind,
                AlgorithmCodes.AuthenticatedEncryption.Aes256Gcm
            },
            {
                AlgorithmCodes.KeyManagement.EcdhEsAes128,
                InteropKeys.P384Kind,
                AlgorithmCodes.AuthenticatedEncryption.Aes256Gcm
            },
        };

    [Theory]
    [MemberData(nameof(AesCbcEncodeCases))]
    [MemberData(nameof(AesGcmEncodeCases))]
    public async Task EncodeAsync_WhenEncrypted_WritesTheAlgAndEncHeaderParameters(
        string keyManagement,
        string kind,
        string contentEncryption
    )
    {
        using var signer = InteropKeys.Create(InteropKeys.RsaKind);
        using var recipient = InteropKeys.Create(kind);

        var token = await EncodeNestedAsync(
            signer,
            recipient,
            keyManagement,
            contentEncryption,
            CancellationToken.None
        );

        var header = new JsonWebToken(token);
        Assert.Equal((keyManagement, contentEncryption), (header.Alg, header.Enc));
    }

    [Theory]
    [MemberData(nameof(AesCbcEncodeCases))]
    public async Task EncodeAsync_WhenJsonWebTokenHandlerDecryptsAesCbc_ReadsTheSubject(
        string keyManagement,
        string kind,
        string contentEncryption
    )
    {
        var subject = await EncodeAndValidateTokenAsync(
            keyManagement,
            kind,
            contentEncryption,
            CancellationToken.None
        );

        Assert.Equal(InteropTokens.Subject, subject);
    }

    [WindowsTheory]
    [MemberData(nameof(AesGcmEncodeCases))]
    public async Task EncodeAsync_WhenJsonWebTokenHandlerDecryptsAesGcm_ReadsTheSubject(
        string keyManagement,
        string kind,
        string contentEncryption
    )
    {
        var subject = await EncodeAndValidateTokenAsync(
            keyManagement,
            kind,
            contentEncryption,
            CancellationToken.None
        );

        Assert.Equal(InteropTokens.Subject, subject);
    }

    #endregion
}
