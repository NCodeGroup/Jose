// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

// See ADR-1641 decision 1, ADR-1643 decision 6 and ADR-1645.
public sealed class AuthorizationResponseBuilderTests
{
    private const string Issuer = "https://accounts.example.com";
    private const string ClientId = "s6BhdRkqt3";
    private const string Code = "PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA";
    private const string State = "S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the responses at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the parameters of a successful authorization response, the example of JARM §2.1.1: its claims but the
    /// ones a builder writes.
    /// </summary>
    /// <returns>The parameters, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateResponseParameters() =>
        new(StringComparer.Ordinal)
        {
            [AuthorizationParameterNames.Code] = Code,
            [AuthorizationParameterNames.State] = State,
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
    /// Creates a builder over <c>HS256</c> credentials and the response parameters of the example.
    /// </summary>
    /// <param name="credentials">The credentials that sign the response.</param>
    /// <returns>The new builder.</returns>
    private static AuthorizationResponseBuilder CreateBuilder(JoseSigningCredentials credentials) =>
        new(credentials, Issuer, ClientId, UtcNow, CreateResponseParameters());

    /// <summary>
    /// Encodes what a builder builds, and validates it with the authorization response profile, which allows only
    /// <c>HS256</c>, <c>dir</c> and <c>A256GCM</c>.
    /// </summary>
    /// <param name="provider">The provider that holds the encoder and the validator.</param>
    /// <param name="builder">The builder of the response.</param>
    /// <param name="configureParameters">The action that sets the keys of the validation.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> EncodeAndValidateAsync(
        ServiceProvider provider,
        AuthorizationResponseBuilder builder,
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
        validationParameters.ValidateAuthorizationResponse(Issuer, ClientId);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AuthorizationResponseBuilder(
                null!,
                Issuer,
                ClientId,
                UtcNow,
                CreateResponseParameters()
            )
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Theory]
    [InlineData("", ClientId, "issuer")]
    [InlineData(Issuer, "", "clientId")]
    public async Task Constructor_WhenTheIssuerOrClientIdIsEmpty_ThrowsArgumentException(
        string issuer,
        string clientId,
        string paramName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));

        var exception = Assert.Throws<ArgumentException>(() =>
            new AuthorizationResponseBuilder(
                credentials,
                issuer,
                clientId,
                UtcNow,
                CreateResponseParameters()
            )
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public async Task Constructor_WhenTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AuthorizationResponseBuilder(
                credentials,
                issuer!,
                clientId!,
                UtcNow,
                CreateResponseParameters()
            )
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheResponseParametersAreNull_ThrowsArgumentNullException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AuthorizationResponseBuilder(credentials, Issuer, ClientId, UtcNow, null!)
        );

        Assert.Equal("responseParameters", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheResponseParametersAreEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var responseParameters = new Dictionary<string, object>();

        var exception = Assert.Throws<ArgumentException>(() =>
            new AuthorizationResponseBuilder(
                credentials,
                Issuer,
                ClientId,
                UtcNow,
                responseParameters
            )
        );

        Assert.Equal(
            "No response parameter is given. (Parameter 'responseParameters')",
            exception.Message
        );
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    public async Task Constructor_WhenAParameterIsAClaimTheBuilderWrites_ThrowsArgumentException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var responseParameters = new Dictionary<string, object> { [claimName] = "other-value" };

        var exception = Assert.Throws<ArgumentException>(() =>
            new AuthorizationResponseBuilder(
                credentials,
                Issuer,
                ClientId,
                UtcNow,
                responseParameters
            )
        );

        Assert.Equal(
            $"The response parameters hold the '{claimName}' claim, which the builder writes. (Parameter 'responseParameters')",
            exception.Message
        );
    }

    [Fact]
    public async Task Constructor_WhenAParameterNameIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var responseParameters = new Dictionary<string, object> { [""] = "value" };

        var exception = Assert.Throws<ArgumentException>(() =>
            new AuthorizationResponseBuilder(
                credentials,
                Issuer,
                ClientId,
                UtcNow,
                responseParameters
            )
        );

        Assert.Equal(
            "A response parameter name is empty. (Parameter 'responseParameters')",
            exception.Message
        );
    }

    [Fact]
    public async Task Constructor_WhenAParameterValueIsNull_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var responseParameters = new Dictionary<string, object>
        {
            [AuthorizationParameterNames.State] = null!,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new AuthorizationResponseBuilder(
                credentials,
                Issuer,
                ClientId,
                UtcNow,
                responseParameters
            )
        );

        Assert.Equal(
            "The response parameter 'state' is null. (Parameter 'responseParameters')",
            exception.Message
        );
    }

    [Fact]
    public async Task Constructor_WhenTheParametersChangeAfterwards_KeepsTheGivenValues()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var responseParameters = CreateResponseParameters();
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            UtcNow,
            responseParameters
        );

        responseParameters[AuthorizationParameterNames.State] = "changed";
        responseParameters["added"] = "value";

        Assert.Equal(State, builder.ResponseParameters[AuthorizationParameterNames.State]);
        Assert.False(builder.ResponseParameters.ContainsKey("added"));
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheJwtType()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal("JWT", parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_KeepsTheEncoderFromAddingTimes()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.False(parameters.EnsureTokenLifetime);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsNoNotBefore()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Null(parameters.NotBefore);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheServerAsIssuer()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(Issuer, parameters.Issuer);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheClientAsTheSoleAudience()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(ClientId, Assert.Single(parameters.Audience));
    }

    [Fact]
    public async Task Build_WhenCalled_WritesTheResponseParametersAndNothingElse()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(2, parameters.ExtraPayloadClaims.Count);
        Assert.Equal(Code, parameters.ExtraPayloadClaims[AuthorizationParameterNames.Code]);
        Assert.Equal(State, parameters.ExtraPayloadClaims[AuthorizationParameterNames.State]);
    }

    [Fact]
    public async Task Build_WhenNoLifetimeIsSet_ExpiresFiveMinutesAfterIssue()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var builder = CreateBuilder(CreateCredentials(provider, CreateSigningKey(provider)));

        var parameters = builder.Build();

        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow.AddMinutes(5), parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenTheLifetimeIsSet_ExpiresAfterIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            UtcNow,
            CreateResponseParameters()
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
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            UtcNow,
            CreateResponseParameters()
        )
        {
            Lifetime = TimeSpan.FromSeconds(seconds),
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The lifetime is not positive.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheResponseExpiresAtTheLargestTime_SetsExpiresToMaxValue()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            issuedAt,
            CreateResponseParameters()
        )
        {
            Lifetime = DateTimeOffset.MaxValue - issuedAt,
        };

        var parameters = builder.Build();

        Assert.Equal(DateTimeOffset.MaxValue, parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenTheResponseWouldExpireOneTickPastTheLargestTime_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider, CreateSigningKey(provider));
        var issuedAt = DateTimeOffset.MaxValue.AddSeconds(-30);
        var lifetime = DateTimeOffset.MaxValue - issuedAt + TimeSpan.FromTicks(1);
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            issuedAt,
            CreateResponseParameters()
        )
        {
            Lifetime = lifetime,
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The response would expire past the largest time.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenNoEncryptionCredentialsAreSet_LeavesTheResponseSignedOnly()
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
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            UtcNow,
            CreateResponseParameters()
        )
        {
            EncryptionCredentials = encryptionCredentials,
        };

        var parameters = builder.Build();

        Assert.Same(encryptionCredentials, parameters.EncryptionCredentials);
    }

    [Fact]
    public async Task Build_WhenSignedAndValidated_ExposesTheCodeAndTheState()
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
        Assert.Equal(Code, result.DecodedJwt.GetCode());
        Assert.Equal(State, result.DecodedJwt.GetState());
    }

    [Fact]
    public async Task Build_WhenSignedThenEncryptedAndValidated_ExposesTheCodeAndTheState()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateSigningKey(provider);
        var encryptionKey = CreateEncryptionKey(provider);
        var credentials = CreateCredentials(provider, key);
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            UtcNow,
            CreateResponseParameters()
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
        Assert.Equal(Code, result.DecodedJwt.GetCode());
        Assert.Equal(State, result.DecodedJwt.GetState());
    }

    [Fact]
    public async Task Build_WhenAnErrorResponseIsSignedAndValidated_ExposesTheError()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateSigningKey(provider);
        var credentials = CreateCredentials(provider, key);
        var responseParameters = new Dictionary<string, object>
        {
            [AuthorizationParameterNames.Error] = "access_denied",
            [AuthorizationParameterNames.State] = State,
        };
        var builder = new AuthorizationResponseBuilder(
            credentials,
            Issuer,
            ClientId,
            UtcNow,
            responseParameters
        );

        var result = await EncodeAndValidateAsync(
            provider,
            builder,
            parameters => parameters.UseValidationKeys([key]),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.Equal("access_denied", result.DecodedJwt.GetError());
        Assert.Null(result.DecodedJwt.GetCode());
    }

    #endregion
}
