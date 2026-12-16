// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

// BenchmarkDotNet calls a setup or benchmark method with no argument and awaits the Task or ValueTask it returns.
#pragma warning disable NCJ0002, NCJ0003

/// <summary>
/// Measures the public JOSE, JWT, COSE and CWT operations with no telemetry listener: an <c>HS256</c> JWS signing and
/// its verification, a <c>dir</c> and <c>A256GCM</c> JWE encryption and its decryption, an <c>HS256</c> JWT validation,
/// an HMAC 256/256 <c>COSE_Mac0</c> authentication and its verification, and an HMAC 256/256 CWT validation.
/// </summary>
[MemoryDiagnoser]
public class TelemetryBenchmarks
{
    /// <summary>
    /// The claims that each benchmark signs or encrypts.
    /// </summary>
    private const string Payload = """{"sub":"alice","scope":"read write"}""";

    /// <summary>
    /// The issuer of the CWT.
    /// </summary>
    private const string Issuer = "https://issuer.example";

    /// <summary>
    /// Initializes a new instance of the <see cref="TelemetryBenchmarks"/> class.
    /// </summary>
    public TelemetryBenchmarks()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddCoseLibrary().AddCwtLibrary();
        var provider = services.BuildServiceProvider();

        Serializer = provider.GetRequiredService<IJoseSerializer>();
        Validator = provider.GetRequiredService<IJwtValidator>();
        CoseSerializer = provider.GetRequiredService<ICoseSerializer>();
        CwtIssuer = provider.GetRequiredService<ICwtIssuer>();
        CwtValidator = provider.GetRequiredService<ICwtValidator>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm("HS256", out var hs256)
            || !algorithms.TryGetKeyManagementAlgorithm("dir", out var direct)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
        )
            throw new InvalidOperationException("HS256, dir or A256GCM is not registered.");

        var random = new Random(8032);
        var keyBytes = new byte[32];
        random.NextBytes(keyBytes);
        HmacKey = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        random.NextBytes(keyBytes);
        ContentKey = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "dir-1" }, keyBytes);
        ValidationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }.UseValidationKeys([HmacKey]);

        MacCredentials = new CoseCredentials(HmacKey, CoseAlgorithms.HmacSha256);
        CoseParameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            Keys = [HmacKey],
        };
        CwtParameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidIssuers = [Issuer],
            ValidationKeys = [HmacKey],
        };

        SigningEncoder = Serializer.CreateEncoder(
            new JoseSigningParameters(new JoseSigningCredentials(HmacKey, hs256))
        );
        EncryptionEncoder = Serializer.CreateEncoder(
            new JoseEncryptionParameters(new JoseEncryptionCredentials(ContentKey, direct, a256Gcm))
        );
    }

    /// <summary>
    /// Gets the serializer that verifies and decrypts the tokens.
    /// </summary>
    private IJoseSerializer Serializer { get; }

    /// <summary>
    /// Gets the validator that validates the <c>HS256</c> JWS as a JWT.
    /// </summary>
    private IJwtValidator Validator { get; }

    /// <summary>
    /// Gets the policy that accepts the <c>HS256</c> JWS as a JWT signed by <see cref="HmacKey"/>.
    /// </summary>
    private JwtValidationParameters ValidationParameters { get; }

    /// <summary>
    /// Gets the payload of the <c>COSE_Mac0</c> message as bytes.
    /// </summary>
    private static byte[] PayloadBytes { get; } = SecureEncoding.UTF8.GetBytes(Payload);

    /// <summary>
    /// Gets the serializer that authenticates and verifies the <c>COSE_Mac0</c> message.
    /// </summary>
    private ICoseSerializer CoseSerializer { get; }

    /// <summary>
    /// Gets the issuer that issues the CWT.
    /// </summary>
    private ICwtIssuer CwtIssuer { get; }

    /// <summary>
    /// Gets the validator that validates the CWT.
    /// </summary>
    private ICwtValidator CwtValidator { get; }

    /// <summary>
    /// Gets the credentials that authenticate the <c>COSE_Mac0</c> message and the CWT with HMAC 256/256.
    /// </summary>
    private CoseCredentials MacCredentials { get; }

    /// <summary>
    /// Gets the policy that accepts the <c>COSE_Mac0</c> message as authenticated by <see cref="HmacKey"/>.
    /// </summary>
    private CoseVerificationParameters CoseParameters { get; }

    /// <summary>
    /// Gets the policy that accepts the CWT as authenticated by <see cref="HmacKey"/> and issued by the issuer.
    /// </summary>
    private CwtValidationParameters CwtParameters { get; }

    /// <summary>
    /// Gets the parameters that the <c>COSE_Mac0</c> authentication uses.
    /// </summary>
    private CoseEncodingParameters EncodingParameters { get; } = new();

    /// <summary>
    /// Gets or sets the <c>COSE_Mac0</c> message that <see cref="VerifyCoseMac0"/> verifies.
    /// </summary>
    private byte[] Mac0 { get; set; } = [];

    /// <summary>
    /// Gets or sets the CWT that <see cref="ValidateCwtMac0"/> validates.
    /// </summary>
    private byte[] Cwt { get; set; } = [];

    /// <summary>
    /// Gets the key that signs and verifies the <c>HS256</c> JWS.
    /// </summary>
    private SecretKey HmacKey { get; }

    /// <summary>
    /// Gets the key that encrypts and decrypts the <c>dir</c> JWE.
    /// </summary>
    private SecretKey ContentKey { get; }

    /// <summary>
    /// Gets the encoder that signs the payload as an <c>HS256</c> JWS.
    /// </summary>
    private JoseEncoder SigningEncoder { get; }

    /// <summary>
    /// Gets the encoder that encrypts the payload as a <c>dir</c> and <c>A256GCM</c> JWE.
    /// </summary>
    private JoseEncoder EncryptionEncoder { get; }

    /// <summary>
    /// Gets or sets the JWS that <see cref="VerifyHs256"/> verifies.
    /// </summary>
    private string Jws { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the JWE that <see cref="DecryptDirA256Gcm"/> decrypts.
    /// </summary>
    private string Jwe { get; set; } = string.Empty;

    /// <summary>
    /// Makes the JWS and the JWE to verify and decrypt.
    /// </summary>
    /// <returns>A task that completes when both tokens are made.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        Jws = await SigningEncoder.EncodeAsync(Payload, CancellationToken.None);
        Jwe = await EncryptionEncoder.EncodeAsync(Payload, CancellationToken.None);

        var result = await Validator.ValidateAsync(
            Jws,
            ValidationParameters,
            CancellationToken.None
        );
        if (!result.IsValid)
            throw new InvalidOperationException(
                "The HS256 JWS is not a valid JWT.",
                result.Exception
            );

        Mac0 = CoseSerializer.EncodeMac0(PayloadBytes, MacCredentials, EncodingParameters);
        var expiresAt = DateTimeOffset.UtcNow.AddHours(1);
        var issuance = new CwtIssuanceParameters
        {
            Credentials = MacCredentials,
            Issuer = Issuer,
            ExpiresAt = expiresAt,
        };
        Cwt = await CwtIssuer.IssueAsync(issuance, CancellationToken.None);
        var cwtResult = await CwtValidator.ValidateAsync(
            Cwt,
            CwtParameters,
            CancellationToken.None
        );
        if (!cwtResult.IsValid)
            throw new InvalidOperationException("The HMAC 256/256 CWT is not valid.");
    }

    /// <summary>
    /// Signs the payload as an <c>HS256</c> JWS.
    /// </summary>
    /// <returns>A task whose result is the compact JWS.</returns>
    [Benchmark]
    public ValueTask<string> SignHs256() =>
        SigningEncoder.EncodeAsync(Payload, CancellationToken.None);

    /// <summary>
    /// Verifies the <c>HS256</c> JWS and decodes its payload.
    /// </summary>
    /// <returns>A task whose result is the decoded payload.</returns>
    [Benchmark]
    public ValueTask<string> VerifyHs256() =>
        Serializer.DecodeAsync(Jws, HmacKey, CancellationToken.None);

    /// <summary>
    /// Validates the <c>HS256</c> JWS as a JWT.
    /// </summary>
    /// <returns>A task whose result is the validation's result.</returns>
    [Benchmark]
    public ValueTask<JwtValidationResult> ValidateHs256Jwt() =>
        Validator.ValidateAsync(Jws, ValidationParameters, CancellationToken.None);

    /// <summary>
    /// Authenticates the payload as an HMAC 256/256 <c>COSE_Mac0</c> message.
    /// </summary>
    /// <returns>The encoded message.</returns>
    [Benchmark]
    public byte[] EncodeCoseMac0() =>
        CoseSerializer.EncodeMac0(PayloadBytes, MacCredentials, EncodingParameters);

    /// <summary>
    /// Verifies the HMAC 256/256 <c>COSE_Mac0</c> message.
    /// </summary>
    /// <returns>The verified message.</returns>
    [Benchmark]
    public CoseVerifiedMessage VerifyCoseMac0() => CoseSerializer.Verify(Mac0, CoseParameters);

    /// <summary>
    /// Validates the HMAC 256/256 CWT.
    /// </summary>
    /// <returns>A task whose result is the validation's result.</returns>
    [Benchmark]
    public ValueTask<CwtValidationResult> ValidateCwtMac0() =>
        CwtValidator.ValidateAsync(Cwt, CwtParameters, CancellationToken.None);

    /// <summary>
    /// Encrypts the payload as a <c>dir</c> and <c>A256GCM</c> JWE.
    /// </summary>
    /// <returns>A task whose result is the compact JWE.</returns>
    [Benchmark]
    public ValueTask<string> EncryptDirA256Gcm() =>
        EncryptionEncoder.EncodeAsync(Payload, CancellationToken.None);

    /// <summary>
    /// Decrypts the <c>dir</c> and <c>A256GCM</c> JWE and decodes its payload.
    /// </summary>
    /// <returns>A task whose result is the decoded payload.</returns>
    [Benchmark]
    public ValueTask<string> DecryptDirA256Gcm() =>
        Serializer.DecodeAsync(Jwe, ContentKey, CancellationToken.None);
}
#pragma warning restore NCJ0002, NCJ0003
