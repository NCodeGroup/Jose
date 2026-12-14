// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

// See ADR-1641 decision 2, ADR-1643 decision 6 and ADR-1645.
public sealed class ClientAssertionBuilderTests
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";
    private const string ClientSecret = "kDjoA8iB5yqfSE2v3Fx1Nq7eQ0cW6gT9hZ4uL2mR8pY";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the assertions at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates <c>HS256</c> credentials over a key of 32 random bytes.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory and the algorithms, which the test owns.</param>
    /// <returns>The new credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(ServiceProvider provider)
    {
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        return CreateCredentials(provider, key, AlgorithmCodes.DigitalSignature.HmacSha256);
    }

    /// <summary>
    /// Creates credentials that encrypt with <c>dir</c> and <c>A256GCM</c> over a key of 32 random bytes.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory and the algorithms, which the test owns.</param>
    /// <returns>The new credentials.</returns>
    private static JoseEncryptionCredentials CreateEncryptionCredentials(ServiceProvider provider)
    {
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "aes-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(
            algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmCodes.KeyManagement.Direct,
                out var direct
            )
        );
        Assert.True(
            algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmCodes.AuthenticatedEncryption.Aes256Gcm,
                out var aes256Gcm
            )
        );
        return new JoseEncryptionCredentials(key, direct, aes256Gcm);
    }

    /// <summary>
    /// Creates credentials that sign with a key and a signature algorithm.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="signatureAlgorithm">The code of the signature algorithm.</param>
    /// <returns>The new credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(
        ServiceProvider provider,
        SecretKey key,
        string signatureAlgorithm
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(signatureAlgorithm, out var algorithm));
        return new JoseSigningCredentials(key, algorithm);
    }

    /// <summary>
    /// Encodes what a builder builds, and validates it with the client assertion profile that refuses an untyped
    /// assertion.
    /// </summary>
    /// <param name="provider">The provider that holds the encoder and the validator.</param>
    /// <param name="builder">The builder of the assertion.</param>
    /// <param name="validationKey">The key that verifies the signature.</param>
    /// <param name="signatureAlgorithm">The only signature algorithm the validation allows.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> EncodeAndValidateAsync(
        ServiceProvider provider,
        ClientAssertionBuilder builder,
        SecretKey validationKey,
        string signatureAlgorithm,
        CancellationToken cancellationToken
    )
    {
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(builder.Build(), cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [signatureAlgorithm],
        }
            .UseValidationKeys([validationKey])
            .ValidateClientAssertion(ClientId, ServerIssuer, static options =>
                options.AllowUntypedToken = false
            );

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new ClientAssertionBuilder(null!, ClientId, ServerIssuer, UtcNow)
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheClientIdIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new ClientAssertionBuilder(credentials, "", ServerIssuer, UtcNow)
        );

        Assert.Equal("clientId", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheServerIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new ClientAssertionBuilder(credentials, ClientId, "", UtcNow)
        );

        Assert.Equal("authorizationServerIssuer", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheClientAuthenticationType()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.Equal("client-authentication+jwt", parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheClientAsIssuerAndSubject()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.Equal(ClientId, parameters.Issuer);
        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(ClientId, parameters.ExtraPayloadClaims["sub"]);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheServerIssuerAsTheSoleAudience()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.Equal(ServerIssuer, Assert.Single(parameters.Audience));
    }

    [Fact]
    public async Task Build_WhenNoLifetimeIsSet_ExpiresOneMinuteAfterIssue()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow.AddMinutes(1), parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsNotBeforeToTheIssueTime()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.Equal(UtcNow, parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenTheLifetimeIsSet_ExpiresAfterIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            Lifetime = TimeSpan.FromSeconds(30),
        };

        var parameters = builder.Build();

        Assert.Equal(UtcNow.AddSeconds(30), parameters.Expires);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-30)]
    public async Task Build_WhenTheLifetimeIsNotPositive_ThrowsInvalidOperationException(
        int seconds
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            Lifetime = TimeSpan.FromSeconds(seconds),
        };

        Assert.Throws<InvalidOperationException>(() => builder.Build());
    }

    [Fact]
    public async Task Build_WhenTheAssertionExpiresAtTheLargestTime_SetsExpiresToMaxValue()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, issuedAt)
        {
            Lifetime = DateTimeOffset.MaxValue - issuedAt,
        };

        var parameters = builder.Build();

        Assert.Equal(DateTimeOffset.MaxValue, parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenTheAssertionWouldExpireOneTickPastTheLargestTime_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var lifetime = DateTimeOffset.MaxValue - issuedAt + TimeSpan.FromTicks(1);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, issuedAt)
        {
            Lifetime = lifetime,
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The assertion would expire past the largest time.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenNoTokenIdIsSet_WritesSixteenRandomBytes()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        var tokenId = Assert.IsType<string>(parameters.ExtraPayloadClaims["jti"]);
        var bytes = BinaryTextEncoding.DecodeToArray(tokenId, BinaryTextFormat.Base64UrlStrict);
        Assert.Equal(16, bytes.Length);
    }

    [Fact]
    public async Task Build_WhenCalledTwice_WritesAnotherTokenId()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var first = builder.Build();
        var second = builder.Build();

        Assert.NotNull(first.ExtraPayloadClaims);
        Assert.NotNull(second.ExtraPayloadClaims);
        Assert.NotEqual(first.ExtraPayloadClaims["jti"], second.ExtraPayloadClaims["jti"]);
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsSet_WritesIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            TokenId = "dbe39bf3a3ba4238",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("dbe39bf3a3ba4238", parameters.ExtraPayloadClaims["jti"]);
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            TokenId = "",
        };

        Assert.Throws<InvalidOperationException>(() => builder.Build());
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Nbf)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Jti)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAnExtraClaimIsAnother_WritesIt()
    {
        const string claimName = "https://client.example.com/tenant";
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "tenant-1" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("tenant-1", parameters.ExtraPayloadClaims[claimName]);
    }

    [Fact]
    public async Task Build_WhenNoEncryptionCredentialsAreSet_LeavesTheAssertionSignedOnly()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var parameters = builder.Build();

        Assert.Null(parameters.EncryptionCredentials);
    }

    [Fact]
    public async Task Build_WhenTheEncryptionCredentialsAreSet_PassesThemOn()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var encryptionCredentials = CreateEncryptionCredentials(provider);
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow)
        {
            EncryptionCredentials = encryptionCredentials,
        };

        var parameters = builder.Build();

        Assert.Same(encryptionCredentials, parameters.EncryptionCredentials);
    }

    [Fact]
    public async Task Build_WhenSignedWithThePrivateKey_ValidatesUnderTheClientAssertionProfile()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = "client-key-1" };
        var privateKey = keyFactory.CreateEcc(metadata, ecdsa);
        var publicKey = keyFactory.CreateEccPublicKey(metadata, ecdsa);
        var credentials = CreateCredentials(
            provider,
            privateKey,
            AlgorithmCodes.DigitalSignature.EcdsaSha256
        );
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var result = await EncodeAndValidateAsync(
            provider,
            builder,
            publicKey,
            AlgorithmCodes.DigitalSignature.EcdsaSha256,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenSignedWithTheClientSecret_ValidatesUnderTheClientAssertionProfile()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var secretKey = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = ClientId }, ClientSecret.AsSpan());
        var credentials = CreateCredentials(
            provider,
            secretKey,
            AlgorithmCodes.DigitalSignature.HmacSha256
        );
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var result = await EncodeAndValidateAsync(
            provider,
            builder,
            secretKey,
            AlgorithmCodes.DigitalSignature.HmacSha256,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenTheClientSecretKeyIsMadeFromItsUtf8Bytes_ValidatesWithTheKeyMadeFromItsText()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var bytes = new UTF8Encoding(false, true).GetBytes(ClientSecret);
        var bytesKey = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = ClientId }, bytes);
        var textKey = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = ClientId },
            ClientSecret.AsSpan()
        );
        var credentials = CreateCredentials(
            provider,
            bytesKey,
            AlgorithmCodes.DigitalSignature.HmacSha256
        );
        var builder = new ClientAssertionBuilder(credentials, ClientId, ServerIssuer, UtcNow);

        var result = await EncodeAndValidateAsync(
            provider,
            builder,
            textKey,
            AlgorithmCodes.DigitalSignature.HmacSha256,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenTheClientSecretIsShorterThanTheHashSize_FailsToEncode()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var secretKey = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = ClientId }, "short-secret".AsSpan());
        var credentials = CreateCredentials(
            provider,
            secretKey,
            AlgorithmCodes.DigitalSignature.HmacSha256
        );
        var parameters = new ClientAssertionBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow
        ).Build();
        var encoder = provider.GetRequiredService<IJwtEncoder>();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            encoder.EncodeAsync(parameters, CancellationToken.None).AsTask()
        );

        Assert.StartsWith("The secret key", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
