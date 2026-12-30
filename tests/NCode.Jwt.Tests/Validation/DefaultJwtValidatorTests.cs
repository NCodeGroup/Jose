// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Time.Testing;
using Moq;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.LiveCollections;
using NCode.PropertyBag;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jwt.Tests.Validation;

public sealed class DefaultJwtValidatorTests : IAsyncLifetime, IDisposable
{
    private const string Issuer = "https://issuer.example";

    private DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
    private ServiceProvider ServiceProvider { get; }
    private RSA ClientRsa { get; } = RSA.Create(2048);
    private RSA ServerRsa { get; } = RSA.Create(2048);

    public DefaultJwtValidatorTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        // A viable unsecured algorithm, so the validator's refusal of "none" is proven by its name rule alone.
        serviceCollection.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ICollectionDataSource<Algorithm>,
                UnsecuredAlgorithmDataSource
            >()
        );
        ServiceProvider = serviceCollection.BuildServiceProvider();

        SigningKey = CreateRsaKey("client-sig", ClientRsa, use: null, algorithm: null);
        EncryptionKey = CreateRsaKey("server-enc", ServerRsa, use: null, algorithm: null);
    }

    private IJwtIssuer JwtIssuer => ServiceProvider.GetRequiredService<IJwtIssuer>();
    private IJwtValidator Validator => ServiceProvider.GetRequiredService<IJwtValidator>();
    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    private IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    private SecretKey SigningKey { get; }
    private SecretKey EncryptionKey { get; }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    public void Dispose()
    {
        ClientRsa.Dispose();
        ServerRsa.Dispose();
        MockRepository.Verify();
    }

    private SecretKey CreateRsaKey(string keyId, RSA rsa, string? use, string? algorithm) =>
        CreateRsaKey(
            rsa,
            new KeyMetadata
            {
                KeyId = keyId,
                Use = use,
                Algorithm = algorithm,
            }
        );

    private SecretKey CreateRsaKey(RSA rsa, KeyMetadata metadata) =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>().CreateRsa(metadata, rsa);

    private SecretKey CreateRemoteDecryptionKey(IRemoteKeyDecryptor decryptor, string keyId) =>
        ServiceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateRsaRemote(
                new KeyMetadata { KeyId = keyId, Use = SecretKeyUses.Encryption },
                ClientRsa.ExportSubjectPublicKeyInfo(),
                new RemoteKeyBinding
                {
                    Services = RemoteKeyServices.Create(
                        RemoteKeyProviderNames.AwsKms,
                        isDescribed: true,
                        [new(typeof(IRemoteKeyDecryptor), decryptor)]
                    ),
                    Reference = new RemoteKeyReference(
                        RemoteKeyProviderNames.AwsKms,
                        $"arn:aws:kms:eu-west-1:111122223333:key/{keyId}"
                    ),
                    Algorithm = new RemoteDecryptionAlgorithm
                    {
                        Provider = RemoteKeyProviderNames.AwsKms,
                        Algorithm = AlgorithmNames.KeyManagement.RsaOaep256,
                        SecretType = "rsa",
                        KeySizeBits = 2048,
                        KeySpec = "RSA_2048",
                        EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
                    },
                }
            );

    private SecretKey CreateCertificateKey(
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        DateTimeOffset? expiresWhen = null
    )
    {
        var request = new CertificateRequest(
            "CN=client",
            ClientRsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var certificate = request.CreateSelfSigned(notBefore, notAfter);
        return ServiceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .Create(
                new KeyMetadata { KeyId = "client-cert", ExpiresWhen = expiresWhen },
                certificate
            );
    }

    private JoseSigningCredentials CreateSigningCredentials(
        SecretKey secretKey,
        string algorithmName = AlgorithmNames.DigitalSignature.RsaSha256
    ) =>
        Algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm)
            ? new JoseSigningCredentials(secretKey, algorithm)
            : throw new InvalidOperationException(algorithmName);

    private JoseEncryptionCredentials CreateEncryptionCredentials(
        string keyManagementName = AlgorithmNames.KeyManagement.RsaOaep256,
        string contentEncryptionName = AlgorithmNames.AuthenticatedEncryption.Aes128CbcHmacSha256,
        string? compressionName = null
    )
    {
        if (!Algorithms.TryGetKeyManagementAlgorithm(keyManagementName, out var keyManagement))
            throw new InvalidOperationException(keyManagementName);

        if (
            !Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                contentEncryptionName,
                out var contentEncryption
            )
        )
            throw new InvalidOperationException(contentEncryptionName);

        CompressionAlgorithm? compression = null;
        if (
            compressionName is not null
            && !Algorithms.TryGetCompressionAlgorithm(compressionName, out compression)
        )
            throw new InvalidOperationException(compressionName);

        return new JoseEncryptionCredentials(
            EncryptionKey,
            keyManagement,
            contentEncryption,
            compression
        );
    }

    private ValueTask<string> EncodeTokenAsync(
        JoseSigningCredentials? signingCredentials,
        JoseEncryptionCredentials? encryptionCredentials,
        CancellationToken cancellationToken
    ) =>
        JwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = signingCredentials,
                EncryptionCredentials = encryptionCredentials,
                Issuer = Issuer,
                IssuedAt = UtcNow,
                NotBefore = UtcNow,
                Expires = UtcNow.AddMinutes(5),
            },
            cancellationToken
        );

    /// <summary>
    /// Issues a Nested JWT, signed with <see cref="SigningKey"/> and encrypted to <see cref="EncryptionKey"/>, whose
    /// JWE header carries the given members beside the ones the issuer writes.
    /// </summary>
    /// <param name="encryptionHeaderClaims">The members to write to the JWE header.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The encoded token.</returns>
    private ValueTask<string> EncodeNestedTokenAsync(
        IReadOnlyDictionary<string, object> encryptionHeaderClaims,
        CancellationToken cancellationToken
    ) =>
        JwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = CreateSigningCredentials(SigningKey),
                EncryptionCredentials = CreateEncryptionCredentials(),
                ExtraEncryptionHeaderClaims = encryptionHeaderClaims,
                Issuer = Issuer,
                IssuedAt = UtcNow,
                NotBefore = UtcNow,
                Expires = UtcNow.AddMinutes(5),
            },
            cancellationToken
        );

    private ValueTask<string> EncryptContentAsync(
        string content,
        CancellationToken cancellationToken
    )
    {
        var options = new JoseEncryptionParameters(CreateEncryptionCredentials())
        {
            ProtectedHeaders = new Dictionary<string, object>
            {
                [JoseClaimNames.Header.Cty] = JoseTokenTypes.Jwt,
            },
        };

        return JoseSerializer.CreateEncoder(options).EncodeAsync(content, cancellationToken);
    }

    private static string CreateUnsecuredToken()
    {
        static string Encode(string json) =>
            BinaryTextEncoding.EncodeToString(
                SecureEncoding.UTF8.GetBytes(json),
                BinaryTextFormat.Base64UrlStrict
            );

        var header = Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        var payload = Encode($"{{\"iss\":\"{Issuer}\",\"sub\":\"attacker\"}}");
        return $"{header}.{payload}.";
    }

    private async ValueTask<JwtValidationResult> ValidateAsync(
        string token,
        Action<JwtValidationParameters> configure,
        CancellationToken cancellationToken
    )
    {
        var parameters = new JwtValidationParameters();
        configure(parameters);
        return await Validator.ValidateAsync(token, parameters, cancellationToken);
    }

    /// <summary>
    /// Validates a token with new validation parameters of a clock skew, which the callback configures further.
    /// </summary>
    /// <param name="token">The token to validate.</param>
    /// <param name="clockSkew">The clock skew of the parameters.</param>
    /// <param name="configure">The callback that configures the parameters.</param>
    /// <param name="cancellationToken">A token that cancels the validation.</param>
    /// <returns>The result of the validation.</returns>
    private async ValueTask<JwtValidationResult> ValidateAsync(
        string token,
        TimeSpan clockSkew,
        Action<JwtValidationParameters> configure,
        CancellationToken cancellationToken
    )
    {
        var parameters = new JwtValidationParameters { ClockSkew = clockSkew };
        configure(parameters);
        return await Validator.ValidateAsync(token, parameters, cancellationToken);
    }

    /// <summary>
    /// Returns a self-signed certificate of <paramref name="mlDsa"/>, with its private key, valid from an hour before
    /// <see cref="UtcNow"/> to an hour after it.
    /// </summary>
    // The ML-DSA constructor of CertificateRequest is [Experimental] (SYSLIB5006); see ADR-1118.
#pragma warning disable SYSLIB5006
    private X509Certificate2 CreateMlDsaCertificate(MLDsa mlDsa) =>
        new CertificateRequest("CN=client", mlDsa).CreateSelfSigned(
            UtcNow.AddMinutes(-60),
            UtcNow.AddMinutes(60)
        );
#pragma warning restore SYSLIB5006

    /// <summary>
    /// Returns the public <c>AKP</c> JSON Web Key of <paramref name="mlDsa"/> whose <c>x5c</c> holds
    /// <paramref name="certificate"/>.
    /// </summary>
    private static string CreateAkpJwk(MLDsa mlDsa, X509Certificate2 certificate)
    {
        var pub = BinaryTextEncoding.EncodeToString(
            mlDsa.ExportMLDsaPublicKey(),
            BinaryTextFormat.Base64UrlStrict
        );
        var leaf = BinaryTextEncoding.EncodeToString(certificate.RawData, BinaryTextFormat.Base64);
        return $$"""{"kty":"AKP","alg":"{{mlDsa.Algorithm.Name}}","pub":"{{pub}}","x5c":["{{leaf}}"]}""";
    }

    /// <summary>
    /// Reads <paramref name="jwk"/> into a key through the JSON Web Key projection of its <c>kty</c> and the descriptor
    /// of the projection's key type, as a verifier reads a key a party publishes.
    /// </summary>
    private SecretKey ReadJwk(string jwk, KeyMetadata metadata)
    {
        var element = JsonElement.Parse(jwk);
        var projections = ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(projections.TryGetByJwkKeyType("AKP", out var projection));
        var keyTypes = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(keyTypes.TryGet(projection.KeyType, out var descriptor));
        var parameters = projection.ReadPublicKey(element);
        var keyMaterial = BufferFactory.CreateArrayBufferWriter();
        var imported = descriptor.ImportPublicKeyMaterial(parameters, ref keyMaterial);
        return descriptor.DeserializeKeyMaterial(
            metadata,
            imported.SecretEncoding,
            keyMaterial.WrittenSpan
        );
    }

    private sealed class PermissiveNoneSignatureAlgorithm : SignatureAlgorithm
    {
        public override string Name => AlgorithmNames.DigitalSignature.None;

        public override IReadOnlyList<AlgorithmKeyType> KeyTypes { get; } =
        [new(typeof(SecretKey), [])];

        public override HashAlgorithmName HashAlgorithmName => default;

        public override int GetSignatureSizeBytes(int keySizeBits) => 0;

        public override bool TrySign(
            SecretKey secretKey,
            ReadOnlySpan<byte> inputData,
            Span<byte> signature,
            out int bytesWritten
        )
        {
            bytesWritten = 0;
            return true;
        }

        public override bool Verify(
            SecretKey secretKey,
            ReadOnlySpan<byte> inputData,
            ReadOnlySpan<byte> signature
        ) => signature.Length == 0;
    }

    private sealed class UnsecuredAlgorithmDataSource : ICollectionDataSource<Algorithm>
    {
        public IEnumerable<Algorithm> Collection { get; } =
        [new PermissiveNoneSignatureAlgorithm()];

        public IChangeToken GetChangeToken() => NullChangeToken.Singleton;
    }

    #region ValidateAsync Tests

    [Fact]
    public async Task ValidateAsync_WhenSignedJws_Succeeds()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var decodedJwt = Assert.IsType<DecodedJwt>(result.DecodedJwt);
        Assert.Same(SigningKey, decodedJwt.SigningKey);
        Assert.Null(decodedJwt.EncryptionHeader);
        Assert.Null(decodedJwt.DecryptionKey);
    }

    // The payload's "sub" holds the byte 0xFF, which is not UTF-8, in a token whose signature verifies.
    [Fact]
    public async Task ValidateAsync_WhenAPayloadStringIsNotUtf8_Fails()
    {
        ReadOnlyMemory<byte> payload = (byte[])
            [.. "{\"iss\":\"https://issuer.example\",\"sub\":\""u8, 0xFF, .. "\"}"u8];
        var token = await JoseSerializer
            .CreateEncoder(new JoseSigningParameters(CreateSigningCredentials(SigningKey)))
            .EncodeAsync(payload, CancellationToken.None);

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        var exception = Assert.IsType<JwtDecodeException>(result.Exception);
        Assert.Contains(
            "System.Text.Json.JsonException",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    // The payload's "sub" escapes a UTF-16 surrogate that is not half of a pair, in a token whose signature verifies.
    [Fact]
    public async Task ValidateAsync_WhenAPayloadStringEscapesAnUnpairedSurrogate_Fails()
    {
        ReadOnlyMemory<byte> payload =
            """{"iss":"https://issuer.example","sub":"\ud800"}"""u8.ToArray();
        var token = await JoseSerializer
            .CreateEncoder(new JoseSigningParameters(CreateSigningCredentials(SigningKey)))
            .EncodeAsync(payload, CancellationToken.None);

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        var exception = Assert.IsType<JwtDecodeException>(result.Exception);
        Assert.Contains(
            "System.Text.Json.JsonException",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(-60, 60)]
    [InlineData(1, 60)]
    [InlineData(-60, -1)]
    public async Task ValidateAsync_WhenCertificateIsActiveOrWithinClockSkew_Succeeds(
        int notBeforeMinutes,
        int notAfterMinutes
    )
    {
        // The default clock skew is five minutes, so a certificate a minute from either edge of its validity is active.
        var certificateKey = CreateCertificateKey(
            UtcNow.AddMinutes(notBeforeMinutes),
            UtcNow.AddMinutes(notAfterMinutes)
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(certificateKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([certificateKey]).ValidateCertificateLifetime(),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData(60, 120, "not valid before")]
    [InlineData(-120, -60, "not valid after")]
    public async Task ValidateAsync_WhenCertificateIsOutsideItsValidity_Fails(
        int notBeforeMinutes,
        int notAfterMinutes,
        string expectedMessage
    )
    {
        // The key's own expiry lies ahead, so the key is tried and the certificate's validity is what refuses it.
        var certificateKey = CreateCertificateKey(
            UtcNow.AddMinutes(notBeforeMinutes),
            UtcNow.AddMinutes(notAfterMinutes),
            expiresWhen: UtcNow.AddDays(1)
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(certificateKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([certificateKey]).ValidateCertificateLifetime(),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains(expectedMessage, result.Exception.Message, StringComparison.Ordinal);
        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenClockSkewIsTheMaximum_AcceptsACertificateValidFromTomorrow()
    {
        // Only a skew longer than a day accepts a certificate valid from tomorrow, so the result shows the skew reached
        // the certificate rule.
        var certificateKey = CreateCertificateKey(UtcNow.AddDays(1), UtcNow.AddDays(2));
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(certificateKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            TimeSpan.MaxValue,
            x => x.UseValidationKeys([certificateKey]).ValidateCertificateLifetime(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("parameters")]
    [InlineData("token lifetime requirement")]
    [InlineData("certificate lifetime requirement")]
    [InlineData("authentication time requirement")]
    public async Task ValidateAsync_WhenAClockSkewIsNegative_ThrowsNamingTheRule(string source)
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );
        var negative = TimeSpan.FromSeconds(-1);
        var clockSkew = source == "parameters" ? negative : new JwtValidationParameters().ClockSkew;
        Action<JwtValidationParameters> configure = source switch
        {
            "parameters" => _ => { },
            "token lifetime requirement" => x =>
                x.Requirements.Add(new TokenLifetimeRequirement(true, negative)),
            "certificate lifetime requirement" => x =>
                x.Requirements.Add(new CertificateLifetimeRequirement(negative)),
            "authentication time requirement" => x =>
                x.Requirements.Add(
                    new AuthenticationTimeRequirement(TimeSpan.FromMinutes(5), negative)
                ),
            _ => throw new ArgumentOutOfRangeException(nameof(source), source, null),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(token, clockSkew, configure, CancellationToken.None)
        );

        Assert.StartsWith("The clock skew must not be negative", exception.Message);
        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheAuthenticationTimeClockSkewIsZero_ReadsTheToken()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]);
                x.Requirements.Add(
                    new AuthenticationTimeRequirement(TimeSpan.FromMinutes(5), TimeSpan.Zero)
                );
            },
            CancellationToken.None
        );

        // The token carries no auth_time, so a result that names it shows the zero skew was accepted.
        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheMaxAgeIsNegative_ThrowsNamingTheRule()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(
                token,
                x =>
                    x.Requirements.Add(
                        new AuthenticationTimeRequirement(TimeSpan.FromTicks(-1), TimeSpan.Zero)
                    ),
                CancellationToken.None
            )
        );

        Assert.StartsWith("The maximum age must not be negative.", exception.Message);
        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheMaxAgeIsZero_ReadsTheToken()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]);
                x.Requirements.Add(new AuthenticationTimeRequirement(TimeSpan.Zero, TimeSpan.Zero));
            },
            CancellationToken.None
        );

        // The token carries no auth_time, so a result that names it shows the zero maximum age was accepted.
        Assert.Equal(JwtValidationFailureCodes.InvalidAuthTime, result.FailureCode);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public async Task ValidateAsync_WhenTheMaxLifetimeIsNotPositive_ThrowsNamingTheRule(long ticks)
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(
                token,
                x =>
                    x.Requirements.Add(
                        new TokenLifetimeRequirement(true, TimeSpan.Zero)
                        {
                            MaxLifetime = TimeSpan.FromTicks(ticks),
                        }
                    ),
                CancellationToken.None
            )
        );

        Assert.StartsWith("The maximum lifetime must be positive.", exception.Message);
        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheMaxLifetimeIsOneTick_ReadsTheToken()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]);
                x.Requirements.Add(
                    new TokenLifetimeRequirement(true, TimeSpan.Zero)
                    {
                        MaxLifetime = TimeSpan.FromTicks(1),
                    }
                );
            },
            CancellationToken.None
        );

        // The token lives five minutes, so a result that names its lifetime shows the one-tick maximum was accepted.
        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public void ValidateAsync_WhenARequirementTypeHasAClockSkew_ChecksIt()
    {
        var types = typeof(IJwtValidationRequirement)
            .Assembly.GetExportedTypes()
            .Where(type =>
                typeof(IJwtValidationRequirement).IsAssignableFrom(type)
                && type.GetProperty(nameof(TokenLifetimeRequirement.ClockSkew))?.PropertyType
                    == typeof(TimeSpan)
            )
            .Select(type => type.Name)
            .Order(StringComparer.Ordinal);

        // CheckClockSkew names these three; a requirement type with a ClockSkew added later fails here until it does.
        Assert.Equal(
            [
                nameof(AuthenticationTimeRequirement),
                nameof(CertificateLifetimeRequirement),
                nameof(TokenLifetimeRequirement),
            ],
            types
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_WhenReplayIsCheckedWithoutALifetimeThatRequiresExp_Throws(
        bool withLifetime
    )
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );
        Action<JwtValidationParameters> configure = withLifetime
            ? x =>
                x.ValidateTokenLifetime(o => o.RequireExpirationTime = false).ValidateTokenReplay()
            : x => x.ValidateTokenReplay();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(token, configure, CancellationToken.None)
        );

        Assert.StartsWith("A token replay requirement needs", exception.Message);
        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_WhenReplayIsCheckedWithAMaxLifetime_ReadsTheToken()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
                x.UseValidationKeys([SigningKey])
                    .ValidateTokenLifetime(o =>
                    {
                        o.RequireExpirationTime = false;
                        o.MaxLifetime = TimeSpan.FromHours(1);
                    })
                    .ValidateTokenReplay(),
            CancellationToken.None
        );

        // The token carries no jti, so a result that names the claim shows the parameters were accepted.
        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    /// <summary>
    /// A requirement the key resolver adds during a validation, which the validator's checks would refuse, isn't
    /// applied to that validation: the validator checks and applies only the requirements it read when it started.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WhenTheKeyResolverAddsARequirement_AppliesOnlyTheRequirementsItChecked()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );
        var added = new TokenLifetimeRequirement(true, TimeSpan.Zero)
        {
            MaxLifetime = TimeSpan.Zero,
        };
        JwtValidationParameters? parameters = null;

        var result = await ValidateAsync(
            token,
            x =>
            {
                parameters = x;
                x.ResolveValidationKeysAsync = (_, _, _, _) =>
                {
                    x.Requirements.Add(added);
                    return ValueTask.FromResult<IReadOnlyCollection<SecretKey>>([SigningKey]);
                };
            },
            CancellationToken.None
        );

        // A maximum lifetime of zero refuses every token, so a valid result while the parameters hold the added
        // requirement shows it reached neither the checks nor the handlers.
        Assert.NotNull(parameters);
        var requirement = Assert.Single(parameters.Requirements);
        Assert.Same(added, requirement);
        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateAsync_WhenUnsecuredJws_Fails()
    {
        var token = CreateUnsecuredToken();

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains("none", result.Exception.Message, StringComparison.Ordinal);
        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenUnsecuredJws_CarriesAChildOfTheParametersBag()
    {
        JwtValidationParameters? parameters = null;

        var result = await ValidateAsync(
            CreateUnsecuredToken(),
            x =>
            {
                parameters = x;
                x.UseValidationKeys([SigningKey]);
            },
            CancellationToken.None
        );

        Assert.NotNull(parameters);
        Assert.Same(
            parameters.PropertyBag,
            Assert.IsType<LayeredPropertyBag>(result.PropertyBag).Parent
        );
    }

    [Fact]
    public async Task ValidateAsync_WhenUnsecuredJwsAndEmptyKey_Fails()
    {
        var emptyKey = ServiceProvider.GetRequiredService<ISecretKeyFactory>().Empty;
        var token = CreateUnsecuredToken();

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([emptyKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenNestedJwt_DecryptsWithDecryptionKeysAndVerifiesWithValidationKeys()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var decodedJwt = Assert.IsType<DecodedJwt>(result.DecodedJwt);
        Assert.Same(SigningKey, decodedJwt.SigningKey);
        Assert.Same(EncryptionKey, decodedJwt.DecryptionKey);
        Assert.Equal(
            AlgorithmNames.DigitalSignature.RsaSha256,
            decodedJwt.Header.GetProperty(JoseClaimNames.Header.Alg).GetString()
        );
        var encryptionHeader = Assert.NotNull(decodedJwt.EncryptionHeader);
        Assert.Equal(
            AlgorithmNames.KeyManagement.RsaOaep256,
            encryptionHeader.GetProperty(JoseClaimNames.Header.Alg).GetString()
        );
        Assert.Equal(Issuer, decodedJwt.Payload.GetProperty("iss").GetString());
    }

    [Fact]
    public async Task ValidateAsync_WhenNestedJwtWithoutDecryptionKeys_Fails()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey, EncryptionKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains("decryption keys", result.Exception.Message, StringComparison.Ordinal);
        Assert.Equal(JwtValidationFailureCodes.InvalidToken, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenEncryptedWithoutSignature_Fails()
    {
        var token = await EncodeTokenAsync(
            signingCredentials: null,
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains("Nested JWT", result.Exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenNestedJwtEnclosesEncryptedToken_Fails()
    {
        var innerToken = await EncodeTokenAsync(
            signingCredentials: null,
            CreateEncryptionCredentials(),
            CancellationToken.None
        );
        var token = await EncryptContentAsync(innerToken, CancellationToken.None);

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains("JWS", result.Exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenNestedJwtEnclosesUnsecuredJws_Fails()
    {
        var token = await EncryptContentAsync(CreateUnsecuredToken(), CancellationToken.None);

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains("none", result.Exception.Message, StringComparison.Ordinal);
    }

    // See ADR-1710.
    [Fact]
    public async Task ValidateAsync_WhenTheJweHeaderReplicatesTheIss_SucceedsWithReplicatedClaimsValidated()
    {
        var token = await EncodeNestedTokenAsync(
            new Dictionary<string, object> { [JoseClaimNames.Payload.Iss] = Issuer },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
                x.UseValidationKeys([SigningKey])
                    .UseDecryptionKeys([EncryptionKey])
                    .ValidateReplicatedClaims(),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    // See ADR-1710.
    [Fact]
    public async Task ValidateAsync_WhenTheJweHeaderReplicatesAnotherIss_FailsWithInvalidReplicatedClaim()
    {
        var token = await EncodeNestedTokenAsync(
            new Dictionary<string, object>
            {
                [JoseClaimNames.Payload.Iss] = "https://attacker.example",
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
                x.UseValidationKeys([SigningKey])
                    .UseDecryptionKeys([EncryptionKey])
                    .ValidateReplicatedClaims(),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidReplicatedClaim, result.FailureCode);
    }

    // The check is a requirement the caller states, so a policy without it accepts the replica unchecked. See
    // ADR-1710.
    [Fact]
    public async Task ValidateAsync_WhenReplicatedClaimsAreNotValidated_AcceptsAnotherIssInTheJweHeader()
    {
        var token = await EncodeNestedTokenAsync(
            new Dictionary<string, object>
            {
                [JoseClaimNames.Payload.Iss] = "https://attacker.example",
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var encryptionHeader = Assert.NotNull(result.DecodedJwt.EncryptionHeader);
        Assert.Equal(
            "https://attacker.example",
            encryptionHeader.GetProperty(JoseClaimNames.Payload.Iss).GetString()
        );
    }

    [Fact]
    public async Task ValidateAsync_WhenJsonSerialization_Fails()
    {
        var options = new JoseSigningParameters(CreateSigningCredentials(SigningKey))
        {
            Format = JoseSerializationFormat.Flattened,
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(
                new Dictionary<string, object> { ["iss"] = Issuer },
                CancellationToken.None
            );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Contains("compact", result.Exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(new[] { AlgorithmNames.DigitalSignature.RsaSha256 }, true)]
    [InlineData(new[] { AlgorithmNames.DigitalSignature.RsaSsaPssSha256 }, false)]
    [InlineData(new string[0], false)]
    public async Task ValidateAsync_WhenSignatureAlgorithmsSet_PermitsOnlyThoseNamed(
        string[] permitted,
        bool expected
    )
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]);
                x.ValidSignatureAlgorithms = permitted;
            },
            CancellationToken.None
        );

        Assert.Equal(expected, result.IsValid);
    }

    [Theory]
    [InlineData(new[] { AlgorithmNames.KeyManagement.RsaOaep256 }, true)]
    [InlineData(new[] { AlgorithmNames.KeyManagement.RsaOaep }, false)]
    [InlineData(new string[0], false)]
    public async Task ValidateAsync_WhenKeyManagementAlgorithmsSet_PermitsOnlyThoseNamed(
        string[] permitted,
        bool expected
    )
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]);
                x.ValidKeyManagementAlgorithms = permitted;
            },
            CancellationToken.None
        );

        Assert.Equal(expected, result.IsValid);
    }

    [Theory]
    [InlineData(new[] { AlgorithmNames.AuthenticatedEncryption.Aes128CbcHmacSha256 }, true)]
    [InlineData(new[] { AlgorithmNames.AuthenticatedEncryption.Aes256Gcm }, false)]
    public async Task ValidateAsync_WhenContentEncryptionAlgorithmsSet_PermitsOnlyThoseNamed(
        string[] permitted,
        bool expected
    )
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]);
                x.ValidContentEncryptionAlgorithms = permitted;
            },
            CancellationToken.None
        );

        Assert.Equal(expected, result.IsValid);
    }

    [Theory]
    [InlineData(
        AlgorithmNames.Compression.Deflate,
        new[] { AlgorithmNames.Compression.Deflate },
        true
    )]
    [InlineData(AlgorithmNames.Compression.Deflate, new string[0], false)]
    [InlineData(null, new string[0], true)]
    public async Task ValidateAsync_WhenCompressionAlgorithmsSet_PermitsOnlyThoseNamed(
        string? compression,
        string[] permitted,
        bool expected
    )
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(compressionName: compression),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]).UseDecryptionKeys([EncryptionKey]);
                x.ValidCompressionAlgorithms = permitted;
            },
            CancellationToken.None
        );

        Assert.Equal(expected, result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenSignatureAlgorithmIsNotPermitted_FailsWithAlgorithmNotPermitted()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]);
                x.ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.RsaSsaPssSha256];
            },
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    // The permitted algorithms are compared ordinally: a name that differs from the header's only in case permits
    // nothing.
    [Fact]
    public async Task ValidateAsync_WhenAPermittedAlgorithmDiffersOnlyInCase_FailsWithAlgorithmNotPermitted()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x =>
            {
                x.UseValidationKeys([SigningKey]);
                x.ValidSignatureAlgorithms = ["rs256"];
            },
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoDecryptionKeyDecrypts_FailsWithDecryptionFailed()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([SigningKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.IsType<JwtDecodeException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.DecryptionFailed, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoValidationKeyVerifies_DecodeFailureOmitsTheToken()
    {
        var otherKey = CreateRsaKey("server-sig", ServerRsa, use: null, algorithm: null);
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([otherKey]),
            CancellationToken.None
        );

        var exception = Assert.IsType<JwtDecodeException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.InvalidSignature, exception.FailureCode);
        Assert.Contains("'server-sig'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Keys attempted:", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(token, exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(token, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoDecryptionKeyDecrypts_DecodeFailureOmitsTheToken()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([SigningKey]),
            CancellationToken.None
        );

        var exception = Assert.IsType<JwtDecodeException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.DecryptionFailed, exception.FailureCode);
        Assert.Contains("'client-sig'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Keys attempted:", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(token, exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(token, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenAKeyFails_DecodeFailureNamesOnlyTheExceptionTypes()
    {
        const string marker = "service-response-text";
        var decryptor = MockRepository.Create<IRemoteKeyDecryptor>();
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(() =>
                ValueTask.FromException<int>(
                    new InvalidOperationException(marker, new IOException(marker))
                )
            )
            .Verifiable();
        var remoteKey = CreateRemoteDecryptionKey(decryptor.Object, "remote-enc");
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([remoteKey]),
            CancellationToken.None
        );

        var exception = Assert.IsType<JwtDecodeException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.DecryptionFailed, exception.FailureCode);
        Assert.Contains("'remote-enc'", exception.Message, StringComparison.Ordinal);
        Assert.Contains(
            "System.InvalidOperationException -> System.IO.IOException",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(marker, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenKeyDeclaresAnotherUse_DoesNotVerifyWithIt()
    {
        var encryptionOnlyKey = CreateRsaKey(
            "client-enc",
            ClientRsa,
            SecretKeyUses.Encryption,
            algorithm: null
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([encryptionOnlyKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.IsType<JwtSecretKeyNotFoundException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenKeyDeclaresAnotherAlgorithm_DoesNotVerifyWithIt()
    {
        var pssOnlyKey = CreateRsaKey(
            "client-ps256",
            ClientRsa,
            use: null,
            AlgorithmNames.DigitalSignature.RsaSsaPssSha256
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([pssOnlyKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.IsType<JwtSecretKeyNotFoundException>(result.Exception);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheCertificateKeyExpiredPastTheClockSkew_IsNotTried()
    {
        // A certificate key expires with its certificate, so one that expired beyond the clock skew is never tried,
        // whatever the certificate requirement would say.
        var certificateKey = CreateCertificateKey(UtcNow.AddMinutes(-120), UtcNow.AddMinutes(-60));
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(certificateKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([certificateKey]).ValidateCertificateLifetime(),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheKeyExpiredWithinTheClockSkew_StillVerifiesWithIt()
    {
        var justExpiredKey = CreateRsaKey(
            ClientRsa,
            new KeyMetadata { KeyId = "client-just-expired", ExpiresWhen = UtcNow.AddMinutes(-1) }
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([justExpiredKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenClockSkewIsTheMaximum_StillVerifiesWithAnExpiredKey()
    {
        // Only a skew longer than a day keeps a key that expired a day ago, so the result shows the skew reached the
        // key filter.
        var expiredKey = CreateRsaKey(
            ClientRsa,
            new KeyMetadata { KeyId = "client-expired-a-day-ago", ExpiresWhen = UtcNow.AddDays(-1) }
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            TimeSpan.MaxValue,
            x => x.UseValidationKeys([expiredKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheKeyHasExpired_DoesNotVerifyWithIt()
    {
        // The key expired beyond the clock skew, so a token it signed, however fresh, is refused: a key verifies only
        // within its validity window (ADR-1579 decision 4).
        var expiredKey = CreateRsaKey(
            ClientRsa,
            new KeyMetadata { KeyId = "client-expired", ExpiresWhen = UtcNow.AddMinutes(-6) }
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([expiredKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.IsType<JwtSecretKeyNotFoundException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheKeyIsRetiredButNotExpired_VerifiesWithIt()
    {
        // A retired key signs nothing more but still verifies what it signed until it expires
        // (ADR-1579 decisions 3 and 4).
        var retiredKey = CreateRsaKey(
            ClientRsa,
            new KeyMetadata
            {
                KeyId = "client-retired",
                RetiresWhen = UtcNow.AddDays(-1),
                ExpiresWhen = UtcNow.AddSeconds(1),
            }
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            encryptionCredentials: null,
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([retiredKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheDecryptionKeyHasExpired_FailsWithDecryptionFailed()
    {
        var expiredKey = CreateRsaKey(
            ServerRsa,
            new KeyMetadata { KeyId = "server-expired", ExpiresWhen = UtcNow.AddMinutes(-6) }
        );
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([expiredKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.IsType<JwtSecretKeyNotFoundException>(result.Exception);
    }

    [Fact]
    public async Task ValidateAsync_JweHeaderNamesAHeldKid_TriesOnlyThatKey()
    {
        var decryptor = MockRepository.Create<IRemoteKeyDecryptor>();
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(() => ValueTask.FromException<int>(new CryptographicException("refused")))
            .Verifiable(Times.Never());
        var remoteKey = CreateRemoteDecryptionKey(decryptor.Object, "remote-enc");
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([remoteKey, EncryptionKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var decodedJwt = Assert.IsType<DecodedJwt>(result.DecodedJwt);
        Assert.Same(EncryptionKey, decodedJwt.DecryptionKey);
    }

    [Fact]
    public async Task ValidateAsync_JweHeaderNamesAHeldKidThatDoesNotDecrypt_DoesNotTryTheOtherKeys()
    {
        using var otherRsa = RSA.Create(2048);
        var namedKey = CreateRsaKey("server-enc", otherRsa, use: null, algorithm: null);
        var holderKey = CreateRsaKey("server-other", ServerRsa, use: null, algorithm: null);
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([namedKey, holderKey]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.DecryptionFailed, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_JweHeaderNamesAnUnknownKid_TriesEveryKey()
    {
        var decryptor = MockRepository.Create<IRemoteKeyDecryptor>();
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(() => ValueTask.FromException<int>(new CryptographicException("refused")))
            .Verifiable();
        var remoteKey = CreateRemoteDecryptionKey(decryptor.Object, "remote-enc");
        var otherKey = CreateRsaKey("server-other", ServerRsa, use: null, algorithm: null);
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            token,
            x => x.UseValidationKeys([SigningKey]).UseDecryptionKeys([remoteKey, otherKey]),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var decodedJwt = Assert.IsType<DecodedJwt>(result.DecodedJwt);
        Assert.Same(otherKey, decodedJwt.DecryptionKey);
    }

    /// <summary>
    /// A JWT signed with an ML-DSA certificate key validates through a key read from an <c>AKP</c> JSON Web Key whose
    /// <c>x5c</c> holds that certificate, found by the <c>x5t#S256</c> header that names it.
    /// </summary>
    [MlDsaFact]
    public async Task ValidateAsync_WhenX5tS256NamesTheCertificateOfAnAkpJwk_VerifiesWithTheKeyReadFromIt()
    {
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using var certificate = CreateMlDsaCertificate(mlDsa);
        var signingKey = ServiceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .Create(new KeyMetadata { KeyId = "ml-dsa-signer" }, certificate);
        var jwkKey = ReadJwk(
            CreateAkpJwk(mlDsa, certificate),
            new KeyMetadata { KeyId = "ml-dsa-jwk" }
        );
        var otherCertificateKey = CreateCertificateKey(
            UtcNow.AddMinutes(-60),
            UtcNow.AddMinutes(60)
        );
        var keys = ServiceProvider
            .GetRequiredService<ISecretKeyCollectionFactory>()
            .Create([otherCertificateKey, jwkKey]);
        var thumbprint = BinaryTextEncoding.EncodeToString(
            certificate.GetCertHash(HashAlgorithmName.SHA256),
            BinaryTextFormat.Base64UrlStrict
        );
        var token = await JwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = CreateSigningCredentials(
                    signingKey,
                    AlgorithmNames.DigitalSignature.MlDsa65
                ),
                AddKeyIdHeader = false,
                ExtraSignatureHeaderClaims = new Dictionary<string, object>
                {
                    [JoseClaimNames.Header.X5tS256] = thumbprint,
                },
                Issuer = Issuer,
                IssuedAt = UtcNow,
                NotBefore = UtcNow,
                Expires = UtcNow.AddMinutes(5),
            },
            CancellationToken.None
        );
        List<SecretKey>? resolvedKeys = null;

        var result = await ValidateAsync(
            token,
            x =>
                x.ResolveValidationKeysAsync = (joseToken, _, _, _) =>
                {
                    var resolved = DefaultValidationKeyResolver
                        .ResolveValidationKeys(joseToken.ProtectionType, joseToken.Header, keys)
                        .ToList();
                    resolvedKeys = resolved;
                    return ValueTask.FromResult<IReadOnlyCollection<SecretKey>>(resolved);
                },
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        Assert.NotNull(resolvedKeys);
        Assert.Same(jwkKey, Assert.Single(resolvedKeys));
        var decodedJwt = Assert.IsType<DecodedJwt>(result.DecodedJwt);
        Assert.Same(jwkKey, decodedJwt.SigningKey);
    }

    #endregion

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenSignedAndEncrypted_MarksEnclosingJweAsJwt()
    {
        var token = await EncodeTokenAsync(
            CreateSigningCredentials(SigningKey),
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var header = JoseSerializer.Parse(token).Header;

        Assert.True(header.TryGetPropertyValue<string>(JoseClaimNames.Header.Cty, out var cty));
        Assert.Equal(JoseTokenTypes.Jwt, cty);
    }

    [Fact]
    public async Task IssueAsync_WhenOnlyEncrypted_OmitsContentType()
    {
        var token = await EncodeTokenAsync(
            signingCredentials: null,
            CreateEncryptionCredentials(),
            CancellationToken.None
        );

        var header = JoseSerializer.Parse(token).Header;

        Assert.False(header.TryGetProperty(JoseClaimNames.Header.Cty, out _));
    }

    #endregion
}
