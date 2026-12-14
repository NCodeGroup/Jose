// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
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

// See ADR-1641 decision 1, ADR-1643 decision 6 and ADR-1645.
public sealed class RequestObjectBuilderTests
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the request objects at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the authorization request parameters of the example of <c>RFC 9101</c> §4: the claims of its request
    /// object but the ones a builder writes.
    /// </summary>
    /// <returns>The parameters, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateRequestParameters() =>
        new(StringComparer.Ordinal)
        {
            [AuthorizationParameterNames.ResponseType] = "code id_token",
            [AuthorizationParameterNames.RedirectUri] = "https://client.example.org/cb",
            ["scope"] = "openid",
            [AuthorizationParameterNames.State] = "af0ifjsldkj",
            ["nonce"] = "n-0S6_WzA2Mj",
            ["max_age"] = 86400,
        };

    /// <summary>
    /// Creates an HMAC key of 32 random bytes.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The new key.</returns>
    private static SecretKey CreateSigningKey(ServiceProvider provider) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );

    /// <summary>
    /// Creates a key of 32 random bytes, to encrypt with <c>dir</c> and <c>A256GCM</c>.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The new key.</returns>
    private static SecretKey CreateEncryptionKey(ServiceProvider provider) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "aes-1" },
                RandomNumberGenerator.GetBytes(32)
            );

    /// <summary>
    /// Creates <c>HS256</c> credentials over a key.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <returns>The new credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(ServiceProvider provider, SecretKey key)
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(
            algorithms.TryGetSignatureAlgorithm(
                AlgorithmCodes.DigitalSignature.HmacSha256,
                out var algorithm
            )
        );
        return new JoseSigningCredentials(key, algorithm);
    }

    /// <summary>
    /// Creates credentials that encrypt with <c>dir</c> and <c>A256GCM</c> over a key.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to encrypt with.</param>
    /// <returns>The new credentials.</returns>
    private static JoseEncryptionCredentials CreateEncryptionCredentials(
        ServiceProvider provider,
        SecretKey key
    )
    {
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
    /// Creates a builder over <c>HS256</c> credentials and the request parameters of the example.
    /// </summary>
    /// <param name="credentials">The credentials that sign the request object.</param>
    /// <returns>The new builder.</returns>
    private static RequestObjectBuilder CreateBuilder(JoseSigningCredentials credentials) =>
        new(credentials, ClientId, ServerIssuer, UtcNow, CreateRequestParameters());

    /// <summary>
    /// Encodes what a builder builds, and validates it with the request object profile, which allows only
    /// <c>HS256</c>, <c>dir</c> and <c>A256GCM</c>.
    /// </summary>
    /// <param name="provider">The provider that holds the encoder and the validator.</param>
    /// <param name="builder">The builder of the request object.</param>
    /// <param name="configureParameters">The action that sets the keys of the validation.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> EncodeAndValidateAsync(
        ServiceProvider provider,
        RequestObjectBuilder builder,
        Action<JwtValidationParameters> configureParameters,
        CancellationToken cancellationToken
    )
    {
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(builder.Build(), cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
            ValidKeyManagementAlgorithms = [AlgorithmCodes.KeyManagement.Direct],
            ValidContentEncryptionAlgorithms = [AlgorithmCodes.AuthenticatedEncryption.Aes256Gcm],
        };
        configureParameters(validationParameters);
        validationParameters.ValidateRequestObject(ClientId, ServerIssuer);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new RequestObjectBuilder(
                null!,
                ClientId,
                ServerIssuer,
                UtcNow,
                CreateRequestParameters()
            )
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Theory]
    [InlineData("", ServerIssuer, "clientId")]
    [InlineData(ClientId, "", "authorizationServerIssuer")]
    public async Task Constructor_WhenTheClientIdOrServerIssuerIsEmpty_ThrowsArgumentException(
        string clientId,
        string authorizationServerIssuer,
        string paramName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));

        var exception = Assert.Throws<ArgumentException>(() =>
            new RequestObjectBuilder(
                credentials,
                clientId,
                authorizationServerIssuer,
                UtcNow,
                CreateRequestParameters()
            )
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ServerIssuer, "clientId")]
    [InlineData(ClientId, null, "authorizationServerIssuer")]
    public async Task Constructor_WhenTheClientIdOrServerIssuerIsNull_ThrowsArgumentNullException(
        string? clientId,
        string? authorizationServerIssuer,
        string paramName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new RequestObjectBuilder(
                credentials,
                clientId!,
                authorizationServerIssuer!,
                UtcNow,
                CreateRequestParameters()
            )
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheRequestParametersAreNull_ThrowsArgumentNullException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new RequestObjectBuilder(credentials, ClientId, ServerIssuer, UtcNow, null!)
        );

        Assert.Equal("requestParameters", exception.ParamName);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.ClientId)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Nbf)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Jti)]
    public async Task Constructor_WhenAParameterIsAClaimTheBuilderWrites_ThrowsArgumentException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var requestParameters = new Dictionary<string, object> { [claimName] = "other-value" };

        var exception = Assert.Throws<ArgumentException>(() =>
            new RequestObjectBuilder(credentials, ClientId, ServerIssuer, UtcNow, requestParameters)
        );

        Assert.Equal(
            $"The request parameters hold the '{claimName}' claim, which the builder writes. (Parameter 'requestParameters')",
            exception.Message
        );
    }

    [Theory]
    [InlineData(AuthorizationParameterNames.Request)]
    [InlineData(AuthorizationParameterNames.RequestUri)]
    public async Task Constructor_WhenAParameterIsOneARequestObjectMustNotHold_ThrowsArgumentException(
        string parameterName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var requestParameters = new Dictionary<string, object>
        {
            [parameterName] = "https://client.example.org/request.jwt",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new RequestObjectBuilder(credentials, ClientId, ServerIssuer, UtcNow, requestParameters)
        );

        Assert.Equal(
            $"The request parameters hold the '{parameterName}' parameter, which a request object must not hold. (Parameter 'requestParameters')",
            exception.Message
        );
    }

    [Fact]
    public async Task Constructor_WhenAParameterNameIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var requestParameters = new Dictionary<string, object> { [""] = "value" };

        var exception = Assert.Throws<ArgumentException>(() =>
            new RequestObjectBuilder(credentials, ClientId, ServerIssuer, UtcNow, requestParameters)
        );

        Assert.Equal(
            "A request parameter name is empty. (Parameter 'requestParameters')",
            exception.Message
        );
    }

    [Fact]
    public async Task Constructor_WhenAParameterValueIsNull_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var requestParameters = new Dictionary<string, object>
        {
            [AuthorizationParameterNames.State] = null!,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new RequestObjectBuilder(credentials, ClientId, ServerIssuer, UtcNow, requestParameters)
        );

        Assert.Equal(
            "The request parameter 'state' is null. (Parameter 'requestParameters')",
            exception.Message
        );
    }

    [Fact]
    public async Task Constructor_WhenTheParametersChangeAfterwards_KeepsTheGivenValues()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var requestParameters = CreateRequestParameters();
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            requestParameters
        );

        requestParameters[AuthorizationParameterNames.State] = "changed";
        requestParameters["added"] = "value";

        Assert.Equal("af0ifjsldkj", builder.RequestParameters[AuthorizationParameterNames.State]);
        Assert.False(builder.RequestParameters.ContainsKey("added"));
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheAuthorizationRequestType()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(JoseTokenTypes.AuthorizationRequestJwt, parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheClientAsIssuerAndClientId()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(ClientId, parameters.Issuer);
        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(ClientId, parameters.ExtraPayloadClaims[JoseClaimNames.Payload.ClientId]);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheServerIssuerAsTheSoleAudience()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(ServerIssuer, Assert.Single(parameters.Audience));
    }

    [Fact]
    public async Task Build_WhenCalled_WritesTheRequestParameters()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(8, parameters.ExtraPayloadClaims.Count);
        Assert.Equal(
            "code id_token",
            parameters.ExtraPayloadClaims[AuthorizationParameterNames.ResponseType]
        );
        Assert.Equal(
            "https://client.example.org/cb",
            parameters.ExtraPayloadClaims[AuthorizationParameterNames.RedirectUri]
        );
        Assert.Equal(
            "af0ifjsldkj",
            parameters.ExtraPayloadClaims[AuthorizationParameterNames.State]
        );
        Assert.Equal(86400, parameters.ExtraPayloadClaims["max_age"]);
    }

    [Fact]
    public async Task Build_WhenNoLifetimeIsSet_ExpiresFiveMinutesAfterIssue()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow, parameters.NotBefore);
        Assert.Equal(UtcNow.AddMinutes(5), parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenTheLifetimeIsSet_ExpiresAfterIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            CreateRequestParameters()
        )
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
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            CreateRequestParameters()
        )
        {
            Lifetime = TimeSpan.FromSeconds(seconds),
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The lifetime is not positive.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheRequestObjectExpiresAtTheLargestTime_ExpiresThen()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            issuedAt,
            CreateRequestParameters()
        )
        {
            Lifetime = DateTimeOffset.MaxValue - issuedAt,
        };

        var parameters = builder.Build();

        Assert.Equal(DateTimeOffset.MaxValue, parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenTheRequestObjectWouldExpireOneTickPastTheLargestTime_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var lifetime = DateTimeOffset.MaxValue - issuedAt + TimeSpan.FromTicks(1);
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            issuedAt,
            CreateRequestParameters()
        )
        {
            Lifetime = lifetime,
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The request object would expire past the largest time.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenNoTokenIdIsSet_WritesSixteenRandomBytes()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        var tokenId = Assert.IsType<string>(
            parameters.ExtraPayloadClaims[JoseClaimNames.Payload.Jti]
        );
        var bytes = BinaryTextEncoding.DecodeToArray(tokenId, BinaryTextFormat.Base64UrlStrict);
        Assert.Equal(16, bytes.Length);
    }

    [Fact]
    public async Task Build_WhenCalledTwice_WritesAnotherTokenId()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var first = builder.Build();
        var second = builder.Build();

        Assert.NotNull(first.ExtraPayloadClaims);
        Assert.NotNull(second.ExtraPayloadClaims);
        Assert.NotEqual(
            first.ExtraPayloadClaims[JoseClaimNames.Payload.Jti],
            second.ExtraPayloadClaims[JoseClaimNames.Payload.Jti]
        );
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsSet_WritesIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            CreateRequestParameters()
        )
        {
            TokenId = "dbe39bf3a3ba4238",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("dbe39bf3a3ba4238", parameters.ExtraPayloadClaims[JoseClaimNames.Payload.Jti]);
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            CreateRequestParameters()
        )
        {
            TokenId = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token identifier is empty.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenNoEncryptionCredentialsAreSet_LeavesTheRequestObjectSignedOnly()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Null(parameters.EncryptionCredentials);
    }

    [Fact]
    public async Task Build_WhenTheEncryptionCredentialsAreSet_PassesThemOn()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var encryptionCredentials = CreateEncryptionCredentials(
            provider,
            CreateEncryptionKey(provider)
        );
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            CreateRequestParameters()
        )
        {
            EncryptionCredentials = encryptionCredentials,
        };

        var parameters = builder.Build();

        Assert.Same(encryptionCredentials, parameters.EncryptionCredentials);
    }

    [Fact]
    public async Task Build_WhenSigned_ValidatesUnderTheRequestObjectProfile()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateSigningKey(provider);
        var builder = CreateBuilder(CreateCredentials(provider, key));

        var result = await EncodeAndValidateAsync(
            provider,
            builder,
            parameters => parameters.UseValidationKeys([key]),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenSignedThenEncrypted_ValidatesUnderTheRequestObjectProfile()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateSigningKey(provider);
        var encryptionKey = CreateEncryptionKey(provider);
        var credentials = CreateCredentials(provider, key);
        var builder = new RequestObjectBuilder(
            credentials,
            ClientId,
            ServerIssuer,
            UtcNow,
            CreateRequestParameters()
        )
        {
            EncryptionCredentials = CreateEncryptionCredentials(provider, encryptionKey),
        };

        var result = await EncodeAndValidateAsync(
            provider,
            builder,
            parameters => parameters.UseValidationKeys([key]).UseDecryptionKeys([encryptionKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.NotNull(result.DecodedJwt.EncryptionHeader);
    }

    [Fact]
    public async Task Build_WhenTheCallerAddsTheReplayRequirementAndAMaximumLifetime_RefusesTheSecondPresentation()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateSigningKey(provider);
        var builder = CreateBuilder(CreateCredentials(provider, key));
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateRequestObject(ClientId, ServerIssuer, static options =>
                options.MaxLifetime = TimeSpan.FromMinutes(10)
            )
            .ValidateTokenReplay();
        var validator = provider.GetRequiredService<IJwtValidator>();

        var first = await validator.ValidateAsync(
            token,
            validationParameters,
            CancellationToken.None
        );
        var second = await validator.ValidateAsync(
            token,
            validationParameters,
            CancellationToken.None
        );

        Assert.True(first.IsValid, first.Exception?.Message);
        Assert.Equal(JwtValidationFailureCodes.TokenReplayed, second.FailureCode);
    }

    #endregion
}
