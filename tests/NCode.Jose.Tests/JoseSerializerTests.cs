// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Jose;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Disposables;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.KeyManagement;
using NCode.Jose.Credentials;
using NCode.Jose.Telemetry;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

public class JoseSerializerTests : BaseTests
{
    private JsonSerializerOptions JsonSerializerOptions { get; } =
        new(JsonSerializerDefaults.Web) { TypeInfoResolver = new DefaultJsonTypeInfoResolver() };
    private ServiceProvider ServiceProvider { get; }
    private JoseSerializerOptions JoseSerializerOptions { get; } = new();
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; }
    private Mock<JoseSerializer> MockJoseSerializer { get; }
    private JoseSerializer JoseSerializer { get; }

    public JoseSerializerTests()
    {
        var serviceCollection = new ServiceCollection();
        ConfigureServices(serviceCollection);
        ServiceProvider = serviceCollection.BuildServiceProvider();

        AlgorithmCollectionProvider =
            ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>();
        MockJoseSerializer = CreatePartialMock<JoseSerializer>(
            Options.Create(JoseSerializerOptions),
            AlgorithmCollectionProvider,
            new JoseMetrics(meterFactory: null)
        );
        JoseSerializer = MockJoseSerializer.Object;
    }

    private static void ConfigureServices(IServiceCollection serviceCollection)
    {
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
    }

    protected override async ValueTask DisposeAsyncCore()
    {
        await ServiceProvider.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    private static (object controlKey, SecretKey secretKey) CreateRandomRsaKey(string keyId)
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        var nativeKey = RSA.Create();
        var secretKey = SecretKeyFactory.CreateRsa(metadata, nativeKey);
        return (nativeKey, secretKey);
    }

    // The ECC control key is handed to jose-jwt, which needs the BCL type matching the operation: an ECDsa to sign a
    // JWS, an ECDiffieHellman to agree a JWE content key. Both are returned live (the caller disposes them), because
    // CreateEcc exports the key material rather than taking ownership, so one instance safely backs both sides.

    private static (object controlKey, SecretKey secretKey) CreateRandomEcdsaKey(
        string keyId,
        ECCurve curve
    )
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        var eccKey = ECDsa.Create(curve);
        var secretKey = SecretKeyFactory.CreateEcc(metadata, eccKey);
        return (eccKey, secretKey);
    }

    private static (object controlKey, SecretKey secretKey) CreateRandomEcdhKey(
        string keyId,
        ECCurve curve
    )
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        var eccKey = ECDiffieHellman.Create(curve);
        var secretKey = SecretKeyFactory.CreateEcc(metadata, eccKey);
        return (eccKey, secretKey);
    }

    private static (object controlKey, SecretKey secretKey) CreateRandomEcdhKey(
        string keyId,
        JweEncryption jweEncryption
    )
    {
        var curve = jweEncryption switch
        {
            JweEncryption.A128GCM => ECCurve.NamedCurves.nistP256,
            JweEncryption.A192GCM => ECCurve.NamedCurves.nistP256,
            JweEncryption.A256GCM => ECCurve.NamedCurves.nistP256,
            JweEncryption.A128CBC_HS256 => ECCurve.NamedCurves.nistP256,
            JweEncryption.A192CBC_HS384 => ECCurve.NamedCurves.nistP384,
            JweEncryption.A256CBC_HS512 => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentOutOfRangeException(nameof(jweEncryption), jweEncryption, null),
        };
        return CreateRandomEcdhKey(keyId, curve);
    }

    private static (object controlKey, SecretKey secretKey) CreateRandomSymmetricKey(
        string keyId,
        int bitCount
    )
    {
        var byteCount = bitCount >> 3;
        var bytes = new byte[byteCount];
        RandomNumberGenerator.Fill(bytes);
        var metadata = new KeyMetadata { KeyId = keyId };
        var secretKey = SecretKeyFactory.CreateSymmetric(metadata, bytes);
        return (bytes, secretKey);
    }

    private static (object controlKey, SecretKey secretKey) CreateRandomPassword(string keyId)
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        var password = Guid.NewGuid().ToString("N");
        var keyBytes = SecureEncoding.UTF8.GetBytes(password);
        var secretKey = SecretKeyFactory.CreateSymmetric(metadata, keyBytes);
        return (password, secretKey);
    }

    private static (object? controlKey, SecretKey secretKey) CreateRandomKey(
        string keyId,
        JwsAlgorithm jwsAlgorithm
    )
    {
        switch (jwsAlgorithm)
        {
            case JwsAlgorithm.HS256:
                return CreateRandomSymmetricKey(keyId, 256);

            case JwsAlgorithm.HS384:
                return CreateRandomSymmetricKey(keyId, 384);

            case JwsAlgorithm.HS512:
                return CreateRandomSymmetricKey(keyId, 512);

            case JwsAlgorithm.RS256:
            case JwsAlgorithm.RS384:
            case JwsAlgorithm.RS512:
            case JwsAlgorithm.PS256:
            case JwsAlgorithm.PS384:
            case JwsAlgorithm.PS512:
                return CreateRandomRsaKey(keyId);

            case JwsAlgorithm.ES256:
                return CreateRandomEcdsaKey(keyId, ECCurve.NamedCurves.nistP256);

            case JwsAlgorithm.ES384:
                return CreateRandomEcdsaKey(keyId, ECCurve.NamedCurves.nistP384);

            case JwsAlgorithm.ES512:
                return CreateRandomEcdsaKey(keyId, ECCurve.NamedCurves.nistP521);

            default:
                throw new ArgumentOutOfRangeException(nameof(jwsAlgorithm), jwsAlgorithm, null);
        }
    }

    private static (object controlKey, SecretKey secretKey) CreateRandomKey(
        string keyId,
        JweAlgorithm jweAlgorithm,
        JweEncryption jweEncryption
    ) =>
        jweAlgorithm switch
        {
            JweAlgorithm.DIR => CreateRandomSymmetricKey(keyId, GetBitCount(jweEncryption)),
            JweAlgorithm.RSA_OAEP => CreateRandomRsaKey(keyId),
            JweAlgorithm.RSA_OAEP_256 => CreateRandomRsaKey(keyId),
            JweAlgorithm.RSA_OAEP_384 => CreateRandomRsaKey(keyId),
            JweAlgorithm.RSA_OAEP_512 => CreateRandomRsaKey(keyId),
            JweAlgorithm.ECDH_ES => CreateRandomEcdhKey(keyId, jweEncryption),
            JweAlgorithm.ECDH_ES_A128KW => CreateRandomEcdhKey(keyId, jweEncryption),
            JweAlgorithm.ECDH_ES_A192KW => CreateRandomEcdhKey(keyId, jweEncryption),
            JweAlgorithm.ECDH_ES_A256KW => CreateRandomEcdhKey(keyId, jweEncryption),
            JweAlgorithm.PBES2_HS256_A128KW => CreateRandomPassword(keyId),
            JweAlgorithm.PBES2_HS384_A192KW => CreateRandomPassword(keyId),
            JweAlgorithm.PBES2_HS512_A256KW => CreateRandomPassword(keyId),
            JweAlgorithm.A128KW => CreateRandomSymmetricKey(keyId, 128),
            JweAlgorithm.A128GCMKW => CreateRandomSymmetricKey(keyId, 128),
            JweAlgorithm.A192KW => CreateRandomSymmetricKey(keyId, 192),
            JweAlgorithm.A192GCMKW => CreateRandomSymmetricKey(keyId, 192),
            JweAlgorithm.A256KW => CreateRandomSymmetricKey(keyId, 256),
            JweAlgorithm.A256GCMKW => CreateRandomSymmetricKey(keyId, 256),
            _ => throw new ArgumentOutOfRangeException(nameof(jweAlgorithm), jweAlgorithm, null),
        };

    private static int GetBitCount(JweEncryption jweEncryption) =>
        jweEncryption switch
        {
            JweEncryption.A128GCM => 128,
            JweEncryption.A192GCM => 192,
            JweEncryption.A256GCM => 256,
            JweEncryption.A128CBC_HS256 => 256,
            JweEncryption.A192CBC_HS384 => 386,
            JweEncryption.A256CBC_HS512 => 512,
            _ => throw new ArgumentOutOfRangeException(nameof(jweEncryption), jweEncryption, null),
        };

    public static IEnumerable<object?[]> EncodeDecodeJweTestData
    {
        get
        {
            // The library registers no RSA1_5; Decode_WhenJweUsesRsa15_ThrowsJoseInvalidAlgorithmException covers it.
            var algorithmTypes = Enum.GetValues<JweAlgorithm>()
                .Where(algorithmType => algorithmType != JweAlgorithm.RSA1_5);
            var encryptionTypes = Enum.GetValues<JweEncryption>();
            var compressionTypes = new JweCompression?[] { null, JweCompression.DEF };

            foreach (var algorithmType in algorithmTypes)
            foreach (var encryptionType in encryptionTypes)
            foreach (var compressionType in compressionTypes)
                yield return [algorithmType, encryptionType, compressionType];
        }
    }

    private static string[] Expected { get; } = new[] { "b64" };

    [Theory]
    [MemberData(nameof(EncodeDecodeJweTestData))]
    public async Task EncodeAsync_Jwe(
        JweAlgorithm jweAlgorithm,
        JweEncryption jweEncryption,
        JweCompression? jweCompression
    )
    {
        const string keyId = nameof(keyId);

        var (controlKey, secretKey) = CreateRandomKey(keyId, jweAlgorithm, jweEncryption);
        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;

        var keyManagementAlgorithmName = JwtSettings.JwaHeaderValue(jweAlgorithm);
        var encryptionAlgorithmName = JwtSettings.JweHeaderValue(jweEncryption);
        var compressionAlgorithmName = jweCompression.HasValue
            ? JwtSettings.CompressionHeader(jweCompression.Value)
            : null;

        var originalPayload = new Dictionary<string, object>
        {
            ["key1"] = 1234,
            ["key2"] = 12.34m,
            ["key3"] = "foo",
            ["key4"] = true,
            ["key5"] = DateTimeOffset.Now,
        };

        var originalExtraHeaders = new Dictionary<string, object>
        {
            ["customHeader"] = "customValue",
        };

        // A PBES2 case names the fewest iterations RFC 7518 recommends: jose-jwt's decoder refuses the default
        // counts of PBES2-HS256 and PBES2-HS512, and 36 cases at the default count would add half a minute.
        // DefaultAlgorithmDataSourceTests pins the default counts.
        if (
            jweAlgorithm
            is JweAlgorithm.PBES2_HS256_A128KW
                or JweAlgorithm.PBES2_HS384_A192KW
                or JweAlgorithm.PBES2_HS512_A256KW
        )
        {
            originalExtraHeaders["p2c"] = Pbes2KeyManagementAlgorithm.MinIterationCount;
        }

        if (
            !AlgorithmCollectionProvider.Collection.TryGetKeyManagementAlgorithm(
                keyManagementAlgorithmName,
                out var keyManagementAlgorithm
            )
        )
            throw new InvalidOperationException();

        if (
            !AlgorithmCollectionProvider.Collection.TryGetAuthenticatedEncryptionAlgorithm(
                encryptionAlgorithmName,
                out var encryptionAlgorithm
            )
        )
            throw new InvalidOperationException();

        if (
            string.IsNullOrEmpty(compressionAlgorithmName)
            || !AlgorithmCollectionProvider.Collection.TryGetCompressionAlgorithm(
                compressionAlgorithmName,
                out var compressionAlgorithm
            )
        )
            compressionAlgorithm = null;

        var encryptingCredentials = new JoseEncryptionCredentials(
            secretKey,
            keyManagementAlgorithm,
            encryptionAlgorithm,
            compressionAlgorithm
        );

        var encryptionParameters = new JoseEncryptionParameters(encryptingCredentials)
        {
            JsonOptions = JsonSerializerOptions,
            ProtectedHeaders = originalExtraHeaders,
        };

        var token = await JoseSerializer
            .CreateEncoder(encryptionParameters)
            .EncodeAsync(originalPayload, CancellationToken.None);

        var originalJson = JsonSerializer.Serialize(
            originalPayload,
            JoseSerializerOptions.JsonSerializerOptions
        );
        var deserializedJson = JWT.Decode(token, controlKey);
        var deserializedHeaders = JWT.Headers(token);
        Assert.Equal(originalJson, deserializedJson);

        var customHeader = Assert.Contains("customHeader", deserializedHeaders);
        Assert.Equal("customValue", customHeader);

        var typHeader = Assert.Contains("typ", deserializedHeaders);
        Assert.Equal("JWT", typHeader);

        var algHeader = Assert.Contains("alg", deserializedHeaders);
        Assert.Equal(keyManagementAlgorithmName, algHeader);

        var encHeader = Assert.Contains("enc", deserializedHeaders);
        Assert.Equal(encryptionAlgorithmName, encHeader);

        if (jweCompression is null)
        {
            Assert.DoesNotContain("zip", deserializedHeaders);
        }
        else
        {
            var zipHeader = Assert.Contains("zip", deserializedHeaders);
            Assert.Equal(compressionAlgorithmName, zipHeader);
        }

        if (secretKey.KeySizeBits > 0)
        {
            var kidHeader = Assert.Contains("kid", deserializedHeaders);
            Assert.Equal(secretKey.KeyId, kidHeader);
        }
        else
        {
            Assert.DoesNotContain("kid", deserializedHeaders);
        }

        var decodedToken = JoseSerializer.Parse(token);
        var decodedPayload = await JoseSerializer.DecodeAsync(
            decodedToken,
            secretKey,
            CancellationToken.None
        );
        var decodedHeaders = decodedToken.Header;
        Assert.Equal(JsonSerializer.Serialize(originalPayload), decodedPayload);
        Assert.Equal(
            JsonSerializer.Serialize(deserializedHeaders),
            JsonSerializer.Serialize(decodedHeaders)
        );

        var deserializedToken = JoseSerializer.Parse(token);
        var deserializedPayload = await JoseSerializer.DeserializeAsync<
            IReadOnlyDictionary<string, object>
        >(deserializedToken, secretKey, CancellationToken.None);
        var deserializedHeaders2 = deserializedToken.Header;
        Assert.Equal(
            JsonSerializer.Serialize(originalPayload),
            JsonSerializer.Serialize(deserializedPayload)
        );
        Assert.Equal(
            JsonSerializer.Serialize(deserializedHeaders),
            JsonSerializer.Serialize(deserializedHeaders2)
        );
    }

    [Theory]
    [MemberData(nameof(EncodeDecodeJweTestData))]
    public async Task Decode_Jwe(
        JweAlgorithm jweAlgorithm,
        JweEncryption jweEncryption,
        JweCompression? jweCompression
    )
    {
        const string keyId = nameof(keyId);
        var (controlKey, secretKey) = CreateRandomKey(keyId, jweAlgorithm, jweEncryption);

        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;

        var originalPayload = new Dictionary<string, object>
        {
            ["key1"] = 1234,
            ["key2"] = 12.34,
            ["key3"] = "foo",
            ["key4"] = true,
            ["key5"] = DateTimeOffset.Now,
        };
        var originalExtraHeaders = new Dictionary<string, object>
        {
            ["typ"] = "JWT",
            ["kid"] = keyId,
        };
        var jwtSettings = new JwtSettings();
        var originalToken = JWT.Encode(
            originalPayload,
            controlKey,
            jweAlgorithm,
            jweEncryption,
            jweCompression,
            originalExtraHeaders,
            jwtSettings
        );

        var jsonPayload = JWT.Decode(originalToken, controlKey, jwtSettings);
        Assert.Equal(JsonSerializer.Serialize(originalPayload), jsonPayload);

        var parsedToken = JoseSerializer.Parse(originalToken);
        var actualPayload = await JoseSerializer.DeserializeAsync<Dictionary<string, object>>(
            parsedToken,
            secretKey,
            CancellationToken.None
        );
        var header = parsedToken.Header;
        Assert.Equal(originalPayload, actualPayload);

        var headerToVerify = header.Deserialize<Dictionary<string, object?>>(
            JoseSerializerOptions.JsonSerializerOptions
        );
        Assert.NotNull(headerToVerify);

        var typ = Assert.IsType<string>(Assert.Contains("typ", headerToVerify));
        Assert.Equal("JWT", typ);

        var alg = Assert.IsType<string>(Assert.Contains("alg", headerToVerify));
        Assert.Equal(JwtSettings.JwaHeaderValue(jweAlgorithm), alg);

        var enc = Assert.IsType<string>(Assert.Contains("enc", headerToVerify));
        Assert.Equal(JwtSettings.JweHeaderValue(jweEncryption), enc);

        if (jweCompression.HasValue)
        {
            var zip = Assert.IsType<string>(Assert.Contains("zip", headerToVerify));
            Assert.Equal(JwtSettings.CompressionHeader(jweCompression.Value), zip);
        }
        else
        {
            Assert.DoesNotContain("zip", headerToVerify);
        }

        var kid = Assert.IsType<string>(Assert.Contains("kid", headerToVerify));
        Assert.Equal(keyId, kid);
    }

    [Fact]
    public async Task DecodeString_WhenTheJweIsCompressed_ReturnsThePlaintext()
    {
        const string keyId = nameof(keyId);
        const JweAlgorithm jweAlgorithm = JweAlgorithm.A256GCMKW;
        const JweEncryption jweEncryption = JweEncryption.A256GCM;
        var (controlKey, secretKey) = CreateRandomKey(keyId, jweAlgorithm, jweEncryption);

        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;

        var originalPayload = new string('a', 4096);
        var token = JWT.Encode(
            originalPayload,
            controlKey,
            jweAlgorithm,
            jweEncryption,
            JweCompression.DEF,
            new Dictionary<string, object> { ["kid"] = keyId },
            new JwtSettings()
        );

        var actualPayload = await JoseSerializer.DecodeAsync(
            token,
            secretKey,
            CancellationToken.None
        );

        Assert.Equal(originalPayload, actualPayload);
    }

    [Fact]
    public async Task Decode_WhenJweUsesRsa15_ThrowsJoseInvalidAlgorithmException()
    {
        const string keyId = nameof(keyId);
        var (controlKey, secretKey) = CreateRandomRsaKey(keyId);

        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;

        var payload = new Dictionary<string, object> { ["sub"] = "alice" };
        var token = JWT.Encode(payload, controlKey, JweAlgorithm.RSA1_5, JweEncryption.A256GCM);
        var parsedToken = JoseSerializer.Parse(token);

        var exception = await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await JoseSerializer.DecodeAsync(parsedToken, secretKey, CancellationToken.None)
        );

        Assert.Equal(
            "The `RSA1_5` algorithm is not supported for key management.",
            exception.Message
        );
    }

    [Fact]
    public async Task Deserialize_WhenTheJwsIsUnsecured_ThrowsInvalidAlgorithm()
    {
        var token = JWT.Encode(
            new Dictionary<string, object> { ["key1"] = "value" },
            null,
            JwsAlgorithm.none
        );
        var parsedToken = JoseSerializer.Parse(token);
        var (_, secretKey) = CreateRandomSymmetricKey("key-1", 256);

        var exception = await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await JoseSerializer.DeserializeAsync<Dictionary<string, object>>(
                parsedToken,
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "The `none` algorithm is not supported for digital signatures.",
            exception.Message
        );
    }

    // A compact JWS whose header names an algorithm that the key's type, size or curve doesn't suit, with a signature
    // of the size that algorithm gives for the key, so the signature's size passes and only the key check refuses it.
    [Theory]
    [InlineData("PS256", "oct", 32)]
    [InlineData("RS256", "EC", 32)]
    [InlineData("HS256", "RSA", 32)]
    [InlineData("HS256", "EC", 32)]
    [InlineData("HS384", "oct", 48)]
    [InlineData("ES256", "oct", 64)]
    [InlineData("ES256", "RSA", 64)]
    [InlineData("ES384", "EC", 96)]
    public async Task DecodeAsync_WhenTheJwsAlgorithmDoesNotSuitTheKey_ThrowsJoseInvalidAlgorithmException(
        string algorithm,
        string keyType,
        int signatureSizeBytes
    )
    {
        var (controlKey, secretKey) = CreateRandomKeyOfType(keyType);
        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;
        var header = EncodeHeader(new Dictionary<string, object> { ["alg"] = algorithm });
        var signature = BinaryTextEncoding.EncodeToString(
            new byte[signatureSizeBytes],
            BinaryTextFormat.Base64UrlStrict
        );

        var exception = await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await JoseSerializer.DecodeAsync(
                $"{header}.e30.{signature}",
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The key is not compatible with the algorithm '{algorithm}'.",
            exception.Message
        );
    }

    // A compact JWE whose header names a key management algorithm that the key's type, size or curve doesn't suit. The
    // key is checked before any segment is used, so the segments need only be base64url.
    [Theory]
    [InlineData("RSA-OAEP-256", "oct")]
    [InlineData("A256KW", "RSA")]
    [InlineData("A128KW", "oct")]
    [InlineData("ECDH-ES", "oct")]
    [InlineData("ECDH-ES", "RSA")]
    [InlineData("dir", "EC")]
    public async Task DecodeAsync_WhenTheJweAlgorithmDoesNotSuitTheKey_ThrowsJoseInvalidAlgorithmException(
        string algorithm,
        string keyType
    )
    {
        var (controlKey, secretKey) = CreateRandomKeyOfType(keyType);
        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;
        var header = EncodeHeader(
            new Dictionary<string, object> { ["alg"] = algorithm, ["enc"] = "A128GCM" }
        );

        var exception = await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await JoseSerializer.DecodeAsync(
                $"{header}.AAAA.AAAA.AAAA.AAAA",
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The key is not compatible with the algorithm '{algorithm}'.",
            exception.Message
        );
    }

    // "oct" is a symmetric key of 256 bits, "RSA" an RSA key of 2048 bits and "EC" a P-256 key.
    private static (object controlKey, SecretKey secretKey) CreateRandomKeyOfType(string keyType) =>
        keyType switch
        {
            "oct" => CreateRandomSymmetricKey("key-1", 256),
            "RSA" => CreateRandomRsaKey("key-1"),
            "EC" => CreateRandomEcdsaKey("key-1", ECCurve.NamedCurves.nistP256),
            _ => throw new ArgumentOutOfRangeException(nameof(keyType), keyType, null),
        };

    private static string EncodeHeader(Dictionary<string, object> header) =>
        BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(header),
            BinaryTextFormat.Base64UrlStrict
        );

    [Fact]
    public void DecodeBase64Url_WhenTheDataIsBase64Url_DecodesIt()
    {
        var expected = RandomNumberGenerator.GetBytes(33);

        using var lease = global::NCode.Jose.JoseSerializer.DecodeBase64Url(
            BinaryTextEncoding.EncodeToString(expected, BinaryTextFormat.Base64UrlStrict),
            isSensitive: false,
            out var bytes
        );

        Assert.Equal(expected, bytes.ToArray());
    }

    // A length no base64url value has, characters outside the base64url alphabet, and padding, which JOSE omits
    // (RFC 7515 §2), and a final character whose unused bits are not zero.
    [Theory]
    [InlineData("AAAAA")]
    [InlineData("!!!!")]
    [InlineData("AAA+")]
    [InlineData("AAA/")]
    [InlineData("AA==")]
    [InlineData("AAB")]
    [InlineData("AB")]
    public void DecodeBase64Url_WhenTheDataIsNotBase64Url_ThrowsJoseException(string chars)
    {
        var exception = Assert.Throws<JoseException>(() =>
        {
            using var lease = global::NCode.Jose.JoseSerializer.DecodeBase64Url(
                chars,
                isSensitive: false,
                out _
            );
        });

        Assert.Equal(
            "The JOSE token contains a segment that is not valid base64url.",
            exception.Message
        );
    }

    [Theory]
    [InlineData("!!!!.e30.AAAA")]
    [InlineData("AAAAA.e30.AAAA")]
    public void Parse_WhenTheHeaderIsNotBase64Url_ThrowsJoseException(string token)
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal(
            "The JOSE token contains a segment that is not valid base64url.",
            exception.Message
        );
    }

    // "ew" is the base64url of "{", truncated JSON, and an empty header decodes to no JSON at all.
    [Theory]
    [InlineData("ew.e30.AAAA")]
    [InlineData(".e30.AAAA")]
    [InlineData("""{"protected":"ew","payload":"e30","signature":"AAAA"}""")]
    public void Parse_WhenTheHeaderIsNotJson_ThrowsJoseException(string token)
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal("The JOSE header is not valid JSON.", exception.Message);
        Assert.IsAssignableFrom<JsonException>(exception.InnerException);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("""{"payload":"e30","signature":"AAAA""")]
    [InlineData("""{"payload":"e30","signature":"AAAA"}x""")]
    public void Parse_WhenTheJsonSerializationIsNotJson_ThrowsJoseException(string token)
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal("The JOSE JSON serialization is not valid JSON.", exception.Message);
        Assert.IsAssignableFrom<JsonException>(exception.InnerException);
    }

    // "eyJhbGciOiL_In0" is the base64url of {"alg":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
    [Theory]
    [InlineData("eyJhbGciOiL_In0.e30.AAAA")]
    [InlineData("""{"protected":"eyJhbGciOiL_In0","payload":"e30","signature":"AAAA"}""")]
    public void Parse_WhenTheHeaderIsNotUtf8_ThrowsJoseException(string token)
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal("The JOSE header is not valid UTF-8.", exception.Message);
    }

    // "MQ", "W10" and "ImEi" are the base64url of the JSON number 1, the array [] and the string "a", none of them an
    // object, in a compact JWS, a compact JWE and a JSON serialization.
    [Theory]
    [InlineData("MQ.e30.AAAA")]
    [InlineData("W10.AAAA.AAAA.AAAA.AAAA")]
    [InlineData("""{"protected":"ImEi","payload":"e30","signature":"AAAA"}""")]
    public void Parse_WhenTheHeaderIsNotAnObject_ThrowsJoseException(string token)
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal("The JOSE header is not a JSON object.", exception.Message);
    }

    // A flattened JWS whose protected header "MQ" is the base64url of the JSON number 1, built without Parse, as a
    // caller may, so only the decode's own read of the protected header can refuse it.
    [Fact]
    public async Task Decode_WhenTheJsonJwsProtectedHeaderIsNotAnObject_ThrowsJoseException()
    {
        const string token = """{"protected":"MQ","payload":"e30","signature":"AAAA"}""";
        var jsonToken = new JsonJoseToken(
            JoseProtectionTypes.Jws,
            JoseSerializationFormat.Flattened,
            token,
            JsonElement.Parse(token),
            JsonElement.Parse("{}")
        );
        var (_, secretKey) = CreateRandomSymmetricKey("key-1", 256);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(jsonToken, secretKey, CancellationToken.None)
        );

        Assert.Equal("The JOSE header is not a JSON object.", exception.Message);
    }

    // "eyJzdWIiOiL_In0" is the base64url of {"sub":"?"} whose "?" is the byte 0xFF, which is not UTF-8. The signature
    // is computed over the token's own segments, so the token passes its signature check and only its payload is
    // malformed.
    [Fact]
    public async Task Deserialize_WhenThePayloadIsNotUtf8_ThrowsJsonException()
    {
        var (controlKey, secretKey) = CreateRandomSymmetricKey("key-1", 256);
        var encodedHeader = BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(
                new Dictionary<string, object> { ["alg"] = "HS256", ["kid"] = "key-1" }
            ),
            BinaryTextFormat.Base64UrlStrict
        );
        var signingInput = $"{encodedHeader}.eyJzdWIiOiL_In0";
        var signature = HMACSHA256.HashData(
            (byte[])controlKey,
            SecureEncoding.ASCII.GetBytes(signingInput)
        );
        var token =
            $"{signingInput}.{BinaryTextEncoding.EncodeToString(signature, BinaryTextFormat.Base64UrlStrict)}";

        var exception = await Assert.ThrowsAsync<JsonException>(async () =>
            await JoseSerializer.DeserializeAsync<JsonElement>(
                JoseSerializer.Parse(token),
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal("The JOSE payload is not valid UTF-8.", exception.Message);
    }

    // Signs a payload's base64url with HS256 over the token's own segments, so the token passes its signature check
    // and only its payload is malformed.
    private static (string Token, SecretKey SecretKey) CreateHs256Token(string encodedPayload)
    {
        var (controlKey, secretKey) = CreateRandomSymmetricKey("key-1", 256);
        var encodedHeader = EncodeHeader(
            new Dictionary<string, object> { ["alg"] = "HS256", ["kid"] = "key-1" }
        );
        var signingInput = $"{encodedHeader}.{encodedPayload}";
        var signature = HMACSHA256.HashData(
            (byte[])controlKey,
            SecureEncoding.ASCII.GetBytes(signingInput)
        );
        var encodedSignature = BinaryTextEncoding.EncodeToString(
            signature,
            BinaryTextFormat.Base64UrlStrict
        );
        return ($"{signingInput}.{encodedSignature}", secretKey);
    }

    // Each header escapes a UTF-16 surrogate that is not half of a pair: "eyJhbGciOiJcdWQ4MDAifQ" is the base64url of
    // {"alg":"\ud800"}, and "eyJcdWRjMDAiOjEsImFsZyI6IkhTMjU2In0" is that of {"\udc00":1,"alg":"HS256"}.
    [Theory]
    [InlineData("eyJhbGciOiJcdWQ4MDAifQ.e30.AAAA")]
    [InlineData("eyJcdWRjMDAiOjEsImFsZyI6IkhTMjU2In0.e30.AAAA")]
    [InlineData("""{"protected":"eyJhbGciOiJcdWQ4MDAifQ","payload":"e30","signature":"AAAA"}""")]
    public void Parse_WhenTheHeaderEscapesAnUnpairedSurrogate_ThrowsJoseException(string token)
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal(
            "The JOSE header escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message
        );
    }

    // "eyJhbGciOiJIUzI1NiJ9" is the base64url of {"alg":"HS256"}, so each JSON serialization escapes the surrogate in
    // its own text: in its unprotected header, in its payload or in a member's name.
    [Theory]
    [InlineData(
        """{"protected":"eyJhbGciOiJIUzI1NiJ9","header":{"kid":"\ud800"},"payload":"e30","signature":"AAAA"}"""
    )]
    [InlineData("""{"protected":"eyJhbGciOiJIUzI1NiJ9","payload":"\udc00","signature":"AAAA"}""")]
    [InlineData(
        """{"\ud800":1,"protected":"eyJhbGciOiJIUzI1NiJ9","payload":"e30","signature":"AAAA"}"""
    )]
    public void Parse_WhenTheJsonSerializationEscapesAnUnpairedSurrogate_ThrowsJoseException(
        string token
    )
    {
        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(token));

        Assert.Equal(
            "The JOSE JSON serialization escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message
        );
    }

    // "eyJzdWIiOiJcdWQ4MDAifQ" is the base64url of {"sub":"\ud800"}, whose surrogate is not half of a pair.
    [Fact]
    public async Task Deserialize_WhenThePayloadEscapesAnUnpairedSurrogate_ThrowsJsonException()
    {
        var (token, secretKey) = CreateHs256Token("eyJzdWIiOiJcdWQ4MDAifQ");

        var exception = await Assert.ThrowsAsync<JsonException>(async () =>
            await JoseSerializer.DeserializeAsync<JsonElement>(
                JoseSerializer.Parse(token),
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "The JOSE payload escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message
        );
    }

    // "eyJzdWIiOiL_In0" is the base64url of {"sub":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
    [Fact]
    public async Task Decode_WhenThePayloadIsNotUtf8_ThrowsJoseException()
    {
        var (token, secretKey) = CreateHs256Token("eyJzdWIiOiL_In0");

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None)
        );

        Assert.Equal("The JOSE payload is not valid UTF-8.", exception.Message);
        Assert.Null(exception.InnerException);
    }

    // A segment of a ReadOnlySequence<byte>, so a test splits a payload's bytes where it chooses.
    private sealed class Segment : ReadOnlySequenceSegment<byte>
    {
        public Segment(ReadOnlyMemory<byte> memory) => Memory = memory;

        public Segment Append(ReadOnlyMemory<byte> memory)
        {
            var next = new Segment(memory) { RunningIndex = RunningIndex + Memory.Length };
            Next = next;
            return next;
        }
    }

    private static ReadOnlySequence<byte> CreateSequence(byte[] first, byte[] second)
    {
        var head = new Segment(first);
        var tail = head.Append(second);
        return new ReadOnlySequence<byte>(head, 0, tail, tail.Memory.Length);
    }

    // Each text holds, from its seventh byte, a character of two or four UTF-8 bytes that the split cuts.
    [Theory]
    [InlineData("{\"a\":\"\u00e9\"}", 7)]
    [InlineData("{\"a\":\"\U0001F600\"}", 7)]
    [InlineData("{\"a\":\"\U0001F600\"}", 8)]
    [InlineData("{\"a\":\"\U0001F600\"}", 9)]
    public void IsValidUtf8_WhenACharacterSpansTwoSegments_ReturnsTrue(string text, int split)
    {
        var bytes = SecureEncoding.UTF8.GetBytes(text);
        var sequence = CreateSequence(bytes[..split], bytes[split..]);

        var result = global::NCode.Jose.JoseSerializer.IsValidUtf8(sequence);

        Assert.True(result);
    }

    // The second segment holds the byte 0xFF, which is not UTF-8.
    [Fact]
    public void IsValidUtf8_WhenTheSecondSegmentIsNotUtf8_ReturnsFalse()
    {
        var sequence = CreateSequence("{\"a\":\""u8.ToArray(), [0xFF, .. "\"}"u8]);

        var result = global::NCode.Jose.JoseSerializer.IsValidUtf8(sequence);

        Assert.False(result);
    }

    // The last segment ends with 0xC3, the first byte of a two-byte character whose second byte never comes.
    [Fact]
    public void IsValidUtf8_WhenTheLastCharacterIsIncomplete_ReturnsFalse()
    {
        var sequence = CreateSequence("{\"a\":\""u8.ToArray(), [0xC3]);

        var result = global::NCode.Jose.JoseSerializer.IsValidUtf8(sequence);

        Assert.False(result);
    }

    // A string value is handed out as its own UTF-8 bytes, never as a JSON string.
    [Fact]
    public void SerializeToUtf8_WhenTheValueIsAString_HandsOutItsUtf8Bytes()
    {
        const string value = "{\"a\":\"\u00e9\"}";
        var expected = SecureEncoding.UTF8.GetBytes(value);

        using var lease = JoseSerializer.SerializeToUtf8(
            value,
            options: null,
            out ReadOnlyMemory<byte> bytes
        );

        Assert.Equal(expected, bytes.ToArray());
    }

    // Any other value is handed out as its JSON, written with the options the caller gives.
    [Fact]
    public void SerializeToUtf8_WhenTheValueIsAnObject_HandsOutItsJson()
    {
        var value = new Dictionary<string, object> { ["key1"] = "p-value" };
        var expected = JsonSerializer.SerializeToUtf8Bytes(value, JsonSerializerOptions);

        using var lease = JoseSerializer.SerializeToUtf8(
            value,
            JsonSerializerOptions,
            out ReadOnlyMemory<byte> bytes
        );

        Assert.Equal(expected, bytes.ToArray());
    }

    // The span overload hands out the same bytes as the memory overload it reads them from.
    [Fact]
    public void SerializeToUtf8_WhenTheBytesAreASpan_HandsOutTheSameJson()
    {
        var value = new Dictionary<string, object> { ["key1"] = "p-value" };
        var expected = JsonSerializer.SerializeToUtf8Bytes(value, JsonSerializerOptions);

        using var lease = JoseSerializer.SerializeToUtf8(
            value,
            JsonSerializerOptions,
            out ReadOnlySpan<byte> bytes
        );

        Assert.Equal(expected, bytes.ToArray());
    }

    // The signature is computed over the token's own segments, so the token passes its signature check and only its
    // payload is malformed.
    [Fact]
    public async Task Decode_WhenTheJwsPayloadIsNotBase64Url_ThrowsJoseException()
    {
        var (controlKey, secretKey) = CreateRandomSymmetricKey("key-1", 256);
        var encodedHeader = BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(
                new Dictionary<string, object> { ["alg"] = "HS256", ["kid"] = "key-1" }
            ),
            BinaryTextFormat.Base64UrlStrict
        );
        var signingInput = $"{encodedHeader}.!!!!";
        var signature = HMACSHA256.HashData(
            (byte[])controlKey,
            SecureEncoding.ASCII.GetBytes(signingInput)
        );
        var token =
            $"{signingInput}.{BinaryTextEncoding.EncodeToString(signature, BinaryTextFormat.Base64UrlStrict)}";

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(
                JoseSerializer.Parse(token),
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "The JOSE token contains a segment that is not valid base64url.",
            exception.Message
        );
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task Decode_WhenAJweSegmentIsNotBase64Url_ThrowsJoseException(int segment)
    {
        var (controlKey, secretKey) = CreateRandomSymmetricKey("key-1", 128);
        var token = JWT.Encode(
            "payload",
            controlKey,
            JweAlgorithm.A128KW,
            JweEncryption.A128GCM,
            extraHeaders: new Dictionary<string, object> { ["kid"] = "key-1" }
        );
        var segments = token.Split('.');
        segments[segment] = "!!!!" + segments[segment][4..];
        var tampered = string.Join('.', segments);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(
                JoseSerializer.Parse(tampered),
                secretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "The JOSE token contains a segment that is not valid base64url.",
            exception.Message
        );
    }

    public static IEnumerable<object[]> GetEncodeDecodeJwsTestData()
    {
        // The library implements no `none` algorithm (ADR-1282).
        var jwsAlgorithms = Enum.GetValues<JwsAlgorithm>()
            .Where(algorithm => algorithm != JwsAlgorithm.none);
        foreach (var jwsAlgorithm in jwsAlgorithms)
        {
            yield return [jwsAlgorithm, true, false];
            yield return [jwsAlgorithm, true, true];
            yield return [jwsAlgorithm, false, true];
        }
    }

    [Theory]
    [MemberData(nameof(GetEncodeDecodeJwsTestData))]
    public async Task Decode_Jws(JwsAlgorithm jwsAlgorithm, bool encodePayload, bool detachPayload)
    {
        const string keyId = nameof(keyId);

        var (controlKey, secretKey) = CreateRandomKey(keyId, jwsAlgorithm);

        using var disposableNativeKey = controlKey as IDisposable ?? Disposable.Empty;

        var originalPayload = new Dictionary<string, object>
        {
            ["key1"] = 1234,
            ["key2"] = 12.34,
            ["key3"] = "foo",
            ["key4"] = true,
            ["key5"] = DateTimeOffset.Now,
        };

        var originalExtraHeaders = new Dictionary<string, object>
        {
            ["typ"] = "JWT",
            ["kid"] = keyId,
        };

        var jwtSettings = new JwtSettings();
        var jwtOptions = new JwtOptions
        {
            EncodePayload = encodePayload,
            DetachPayload = detachPayload,
        };

        var originalToken = JWT.Encode(
            originalPayload,
            controlKey,
            jwsAlgorithm,
            originalExtraHeaders,
            jwtSettings,
            jwtOptions
        );

        var originalPayloadJson = JsonSerializer.Serialize(
            originalPayload,
            JoseSerializerOptions.JsonSerializerOptions
        );
        var detachedPayload = detachPayload ? originalPayloadJson : null;

        var jsonPayload = JWT.Decode(originalToken, controlKey, jwtSettings, detachedPayload);
        Assert.Equal(JsonSerializer.Serialize(originalPayload), jsonPayload);

        var parsedToken = JoseSerializer.Parse(originalToken);
        JsonElement header;
        if (detachPayload)
        {
            JoseSerializer.VerifyJws(
                parsedToken,
                secretKey,
                originalPayload,
                JsonSerializerOptions
            );
            header = parsedToken.Header;
        }
        else
        {
            var actualPayload = await JoseSerializer.DeserializeAsync<Dictionary<string, object>>(
                parsedToken,
                secretKey,
                CancellationToken.None
            );
            header = parsedToken.Header;
            Assert.Equal(originalPayload, actualPayload);
        }

        var headerToVerify = header.Deserialize<Dictionary<string, object?>>(
            JoseSerializerOptions.JsonSerializerOptions
        );
        Assert.NotNull(headerToVerify);

        var typ = Assert.IsType<string>(Assert.Contains("typ", headerToVerify));
        Assert.Equal("JWT", typ);

        var alg = Assert.IsType<string>(Assert.Contains("alg", headerToVerify));
        Assert.Equal(JwtSettings.JwsHeaderValue(jwsAlgorithm), alg);

        var kid = Assert.IsType<string>(Assert.Contains("kid", headerToVerify));
        Assert.Equal(keyId, kid);
    }

    [Theory]
    [MemberData(nameof(GetEncodeDecodeJwsTestData))]
    public async Task EncodeAsync_Jws(
        JwsAlgorithm jwsAlgorithm,
        bool encodePayload,
        bool detachPayload
    )
    {
        const string keyId = nameof(keyId);

        var (controlKey, secretKey) = CreateRandomKey(keyId, jwsAlgorithm);
        var signatureAlgorithmName = JwtSettings.JwsHeaderValue(jwsAlgorithm);

        if (
            !AlgorithmCollectionProvider.Collection.TryGetSignatureAlgorithm(
                signatureAlgorithmName,
                out var signatureAlgorithm
            )
        )
            throw new InvalidOperationException();

        var payload = new Dictionary<string, object> { ["key1"] = "p-value" };
        var extraHeaders = new Dictionary<string, object> { ["header1"] = "h-value" };

        var signingCredentials = new JoseSigningCredentials(secretKey, signatureAlgorithm);

        var signingParameters = new JoseSigningParameters(
            new JoseSignatureParameters(signingCredentials) { ProtectedHeaders = extraHeaders }
        )
        {
            EncodePayload = encodePayload,
            DetachPayload = detachPayload,
            JsonOptions = JsonSerializerOptions,
        };

        var encoder = JoseSerializer.CreateEncoder(signingParameters);
        var token = await encoder.EncodeAsync(payload, CancellationToken.None);

        var json = JsonSerializer.Serialize(payload, JoseSerializerOptions.JsonSerializerOptions);
        var token2 = await encoder.EncodeAsync(json, CancellationToken.None);

        var parsedToken = JoseSerializer.Parse(token);
        var parsedToken2 = JoseSerializer.Parse(token2);
        JsonElement deserializedHeaders;
        if (detachPayload)
        {
            JoseSerializer.VerifyJws(parsedToken, secretKey, payload, JsonSerializerOptions);
            deserializedHeaders = parsedToken.Header;
            JoseSerializer.VerifyJws(parsedToken, secretKey, json);
            var deserializedHeaders2 = parsedToken.Header;

            JoseSerializer.VerifyJws(parsedToken2, secretKey, payload, JsonSerializerOptions);
            var deserializedHeaders3 = parsedToken2.Header;
            JoseSerializer.VerifyJws(parsedToken2, secretKey, json);
            var deserializedHeaders4 = parsedToken2.Header;

            Assert.Equal(
                JsonSerializer.Serialize(deserializedHeaders),
                JsonSerializer.Serialize(deserializedHeaders2)
            );
            Assert.Equal(
                JsonSerializer.Serialize(deserializedHeaders),
                JsonSerializer.Serialize(deserializedHeaders3)
            );
            Assert.Equal(
                JsonSerializer.Serialize(deserializedHeaders),
                JsonSerializer.Serialize(deserializedHeaders4)
            );
        }
        else
        {
            var deserialized = await JoseSerializer.DeserializeAsync<
                IReadOnlyDictionary<string, object>
            >(parsedToken, secretKey, CancellationToken.None);
            deserializedHeaders = parsedToken.Header;
            Assert.Equal(JsonSerializer.Serialize(payload), JsonSerializer.Serialize(deserialized));

            var deserialized2 = await JoseSerializer.DeserializeAsync<
                IReadOnlyDictionary<string, object>
            >(parsedToken2, secretKey, CancellationToken.None);
            var deserializedHeaders2 = parsedToken2.Header;
            Assert.Equal(
                JsonSerializer.Serialize(payload),
                JsonSerializer.Serialize(deserialized2)
            );
            Assert.Equal(
                JsonSerializer.Serialize(deserializedHeaders),
                JsonSerializer.Serialize(deserializedHeaders2)
            );

            var controlPayload = JWT.Decode<Dictionary<string, object>>(token, controlKey);
            Assert.Equal(
                JsonSerializer.Serialize(payload),
                JsonSerializer.Serialize(controlPayload)
            );
        }

        var headerToVerify = deserializedHeaders.Deserialize<Dictionary<string, object?>>(
            JoseSerializerOptions.JsonSerializerOptions
        );
        Assert.NotNull(headerToVerify);

        if (secretKey.KeySizeBits > 0)
        {
            var kidHeader = Assert.Contains("kid", headerToVerify);
            Assert.Equal(secretKey.KeyId, kidHeader);
        }

        if (encodePayload)
        {
            Assert.DoesNotContain("b64", headerToVerify);
            Assert.DoesNotContain("crit", headerToVerify);
        }
        else
        {
            var b64Header = Assert.Contains("b64", headerToVerify);
            Assert.Equal(false, b64Header);

            var criticalHeader = Assert.Contains("crit", headerToVerify);
            Assert.Equal(Expected, criticalHeader);
        }

        var typHeader = Assert.Contains("typ", headerToVerify);
        Assert.Equal("JWT", typHeader);

        var algHeader = Assert.Contains("alg", headerToVerify);
        Assert.Equal(signatureAlgorithmName, algHeader);
    }
}
