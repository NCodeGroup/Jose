// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Primitives;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.LiveCollections;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

public class JoseSerializerJsonTests : BaseTests
{
    private const string Payload = """{"foo":"bar","n":123,"flag":true}""";

    /// <summary>
    /// RFC 7520 §4.7's flattened JWS: its JWS Protected Header is empty, so its signature has no <c>protected</c> member
    /// and its unprotected header names its algorithm (RFC 7515 §7.2.1). Its key is RFC 7520 §3.5's.
    /// </summary>
    private const string Rfc7520Section47Jws =
        """{"payload":"SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4","header":{"alg":"HS256","kid":"018c0ae5-4d9b-471b-bfd6-eef314bc7037"},"signature":"xuLifqLGiblpv9zBpuZczWhNj1gARaLV3UxvxhJxZuk"}""";

    /// <summary>
    /// The payload of RFC 7520 §4.6 to §4.8.
    /// </summary>
    private const string Rfc7520Payload =
        "It\u2019s a dangerous business, Frodo, going out your door. You step onto the road, and if you don't keep your feet, there\u2019s no knowing where you might be swept off to.";

    private ServiceProvider ServiceProvider { get; }
    private IJoseSerializer JoseSerializer { get; }
    private IAlgorithmCollection AlgorithmCollection { get; }

    public JoseSerializerJsonTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ICollectionDataSource<Algorithm>,
                FailingSignatureAlgorithmDataSource
            >()
        );
        ServiceProvider = serviceCollection.BuildServiceProvider();

        JoseSerializer = ServiceProvider.GetRequiredService<IJoseSerializer>();
        AlgorithmCollection = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
    }

    protected override async ValueTask DisposeAsyncCore()
    {
        await ServiceProvider.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    #region Helpers

    private SignatureAlgorithm GetSignatureAlgorithm(string algorithmName)
    {
        Assert.True(AlgorithmCollection.TryGetSignatureAlgorithm(algorithmName, out var algorithm));
        return algorithm;
    }

    private KeyManagementAlgorithm GetKeyManagementAlgorithm(string algorithmName)
    {
        Assert.True(
            AlgorithmCollection.TryGetKeyManagementAlgorithm(algorithmName, out var algorithm)
        );
        return algorithm;
    }

    private AuthenticatedEncryptionAlgorithm GetAuthenticatedEncryptionAlgorithm(
        string algorithmName
    )
    {
        Assert.True(
            AlgorithmCollection.TryGetAuthenticatedEncryptionAlgorithm(
                algorithmName,
                out var algorithm
            )
        );
        return algorithm;
    }

    private CompressionAlgorithm GetCompressionAlgorithm(string algorithmName)
    {
        Assert.True(
            AlgorithmCollection.TryGetCompressionAlgorithm(algorithmName, out var algorithm)
        );
        return algorithm;
    }

    private static SecretKey CreateRsaKey(string keyId) =>
        SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = keyId }, RSA.Create(2048));

    private static SecretKey CreateSymmetricKey(string keyId, int bitCount)
    {
        var bytes = new byte[bitCount >> 3];
        RandomNumberGenerator.Fill(bytes);
        return SecretKeyFactory.CreateSymmetric(new KeyMetadata { KeyId = keyId }, bytes);
    }

    private JoseSigningCredentials RsaSigningCredentials(string keyId) =>
        new(CreateRsaKey(keyId), GetSignatureAlgorithm(AlgorithmNames.DigitalSignature.RsaSha256));

    private JoseSigningCredentials HmacSigningCredentials(string keyId) =>
        new(
            CreateSymmetricKey(keyId, 256),
            GetSignatureAlgorithm(AlgorithmNames.DigitalSignature.HmacSha256)
        );

    private JoseSigningCredentials EcdsaSigningCredentials(string keyId)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new(
            SecretKeyFactory.CreateEcc(new KeyMetadata { KeyId = keyId }, ecdsa),
            GetSignatureAlgorithm(AlgorithmNames.DigitalSignature.EcdsaSha256)
        );
    }

    // A signature algorithm whose verification fails with the exception it is given: an IOException, as one that
    // reaches a device or a service can, which says nothing about the signature, or a CryptographicException, as the
    // platform's verification raises for a signature it can't check. Its signatures are zeros, since none is ever
    // verified.
    private sealed class FailingSignatureAlgorithm(
        string algorithmName,
        Func<Exception> createException
    ) : SignatureAlgorithm
    {
        public const string UnreachableName = "HS256-UNREACHABLE";

        public const string RefusingName = "HS256-REFUSING";

        public override string Name => algorithmName;

        public override IReadOnlyList<AlgorithmKeyType> KeyTypes { get; } =
        [new(typeof(SymmetricSecretKey), [new KeySizes(minSize: 256, maxSize: 256, skipSize: 0)])];

        public override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA256;

        public override int GetSignatureSizeBytes(int keySizeBits) => 32;

        public override bool TrySign(
            SecretKey secretKey,
            ReadOnlySpan<byte> inputData,
            Span<byte> signature,
            out int bytesWritten
        )
        {
            if (signature.Length < 32)
            {
                bytesWritten = 0;
                return false;
            }

            signature[..32].Clear();
            bytesWritten = 32;
            return true;
        }

        public override bool Verify(
            SecretKey secretKey,
            ReadOnlySpan<byte> inputData,
            ReadOnlySpan<byte> signature
        ) => throw createException();
    }

    private sealed class FailingSignatureAlgorithmDataSource : ICollectionDataSource<Algorithm>
    {
        public IEnumerable<Algorithm> Collection { get; } =
        [
            new FailingSignatureAlgorithm(FailingSignatureAlgorithm.UnreachableName, static () =>
                new IOException("The service that holds the key is unreachable.")
            ),
            new FailingSignatureAlgorithm(FailingSignatureAlgorithm.RefusingName, static () =>
                new CryptographicException("The signature could not be checked.")
            ),
        ];

        public IChangeToken GetChangeToken() => NullChangeToken.Singleton;
    }

    // Adds "zip": "DEF" to the named unprotected header of a flattened JWE, as anyone who handles the token in transit
    // can, since the authentication tag doesn't cover that header.
    private static string AddZipToUnprotectedHeader(string token, string memberName)
    {
        var root = JsonNode.Parse(token) as JsonObject;
        Assert.NotNull(root);
        if (root[memberName] is not JsonObject header)
        {
            header = new JsonObject();
            root[memberName] = header;
        }

        header[JoseClaimNames.Header.Zip] = AlgorithmNames.Compression.Deflate;
        return root.ToJsonString();
    }

    // Edits the members of a JWS or JWE in the JSON serialization that its signatures or its authentication tag don't
    // cover, as anyone who handles the token in transit can.
    private static string EditToken(string token, Action<JsonObject> edit)
    {
        var root = JsonNode.Parse(token) as JsonObject;
        Assert.NotNull(root);
        edit(root);
        return root.ToJsonString();
    }

    /// <summary>
    /// Creates RFC 7520 §3.5's HMAC key.
    /// </summary>
    private static SecretKey CreateRfc7520HmacKey() =>
        SecretKeyFactory.CreateSymmetric(
            new KeyMetadata(),
            BinaryTextEncoding.DecodeToArray(
                "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg",
                BinaryTextFormat.Base64UrlStrict
            )
        );

    #endregion

    #region JWS JSON

    [Fact]
    public async Task EncodeJws_FlattenedSingleSignature_RoundTrips()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.Flattened,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        var root = jsonElement;
        Assert.True(root.TryGetProperty("payload", out _));
        Assert.True(root.TryGetProperty("protected", out _));
        Assert.True(root.TryGetProperty("signature", out _));
        Assert.False(root.TryGetProperty("signatures", out _));

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            credentials.SecretKey,
            CancellationToken.None
        );
        var header = parsed.Header;
        Assert.Equal(Payload, decoded);
        Assert.Equal("RS256", header.GetProperty("alg").GetString());
    }

    [Fact]
    public async Task EncodeJws_GeneralSingleSignature_RoundTrips()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.General,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        var signatures = jsonElement.GetProperty("signatures");
        Assert.Equal(JsonValueKind.Array, signatures.ValueKind);
        Assert.Equal(1, signatures.GetArrayLength());

        var decoded = await JoseSerializer.DecodeAsync(
            token,
            credentials.SecretKey,
            CancellationToken.None
        );
        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task EncodeJws_GeneralMultipleSignatures_RoundTripsWithEachKey()
    {
        var rsa = RsaSigningCredentials("rsa-1");
        var hmac = HmacSigningCredentials("hmac-1");

        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            Signatures = [new JoseSignatureParameters(rsa), new JoseSignatureParameters(hmac)],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        Assert.Equal(2, jsonElement.GetProperty("signatures").GetArrayLength());

        Assert.Equal(
            Payload,
            await JoseSerializer.DecodeAsync(token, rsa.SecretKey, CancellationToken.None)
        );
        Assert.Equal(
            Payload,
            await JoseSerializer.DecodeAsync(token, hmac.SecretKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task EncodeJws_WithUnprotectedHeader_PreservedAndRoundTrips()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(
            new JoseSignatureParameters(credentials)
            {
                AddKeyIdHeader = false,
                UnprotectedHeaders = new Dictionary<string, object> { ["kid"] = "rsa-1" },
            }
        )
        {
            Format = JoseSerializationFormat.Flattened,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        var unprotected = jsonElement.GetProperty("header");
        Assert.Equal("rsa-1", unprotected.GetProperty("kid").GetString());

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            credentials.SecretKey,
            CancellationToken.None
        );
        var header = parsed.Header;
        Assert.Equal(Payload, decoded);
        Assert.Equal("rsa-1", header.GetProperty("kid").GetString());
    }

    [Fact]
    public async Task Parse_WhenTheUnprotectedHeaderNamesAProtectedParameter_ThrowsJoseException()
    {
        var options = new JoseSigningParameters(
            new JoseSignatureParameters(RsaSigningCredentials("rsa-1"))
        )
        {
            Format = JoseSerializationFormat.Flattened,
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        var tamperedToken = EditToken(token, static root =>
            root[JoseClaimNames.Json.Header] = new JsonObject
            {
                [JoseClaimNames.Header.Alg] = AlgorithmNames.DigitalSignature.HmacSha256,
            }
        );

        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(tamperedToken));

        Assert.Equal(
            "The 'alg' header parameter is in more than one header of the JOSE JSON serialization, whose headers must not share a name.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenALaterSignaturesHeadersShareAName_ThrowsJoseException()
    {
        var hmac = HmacSigningCredentials("hmac-1");
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            Signatures =
            [
                new JoseSignatureParameters(RsaSigningCredentials("rsa-1")),
                new JoseSignatureParameters(hmac),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        var tamperedToken = EditToken(token, static root =>
            Assert.IsType<JsonObject>(
                Assert.IsType<JsonArray>(root[JoseClaimNames.Json.Signatures])[1]
            )[JoseClaimNames.Json.Header] = new JsonObject { [JoseClaimNames.Header.Kid] = "rsa-1" }
        );

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(tamperedToken, hmac.SecretKey, CancellationToken.None)
        );

        Assert.Equal(
            "The 'kid' header parameter is in more than one header of the JOSE JSON serialization, whose headers must not share a name.",
            exception.Message
        );
    }

    [Fact]
    public async Task EncodeJws_DetachedPayload_OmitsPayloadMember()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.Flattened,
            DetachPayload = true,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        Assert.False(jsonElement.TryGetProperty("payload", out _));
    }

    [Fact]
    public async Task EncodeJws_UnencodedPayload_RoundTrips()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.General,
            EncodePayload = false,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            credentials.SecretKey,
            CancellationToken.None
        );
        var header = parsed.Header;
        Assert.Equal(Payload, decoded);
        Assert.False(header.GetProperty("b64").GetBoolean());
    }

    [Fact]
    public async Task EncodeJws_CompactUnencodedNonAsciiPayload_RoundTrips()
    {
        const string NonAsciiPayload = "{\"name\":\"café\"}";

        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.Compact,
            EncodePayload = false,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(NonAsciiPayload, CancellationToken.None);

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            credentials.SecretKey,
            CancellationToken.None
        );
        Assert.Equal(NonAsciiPayload, decoded);
    }

    [Fact]
    public async Task EncodeJws_CompactFormatWithMultipleSignatures_Throws()
    {
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.Compact,
            Signatures =
            [
                new JoseSignatureParameters(RsaSigningCredentials("rsa-1")),
                new JoseSignatureParameters(HmacSigningCredentials("hmac-1")),
            ],
        };

        await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );
    }

    [Fact]
    public async Task EncodeJws_FlattenedWithMultipleSignatures_Throws()
    {
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.Flattened,
            Signatures =
            [
                new JoseSignatureParameters(RsaSigningCredentials("rsa-1")),
                new JoseSignatureParameters(HmacSigningCredentials("hmac-1")),
            ],
        };

        await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );
    }

    [Fact]
    public async Task DecodeJws_WrongKey_Throws()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.Flattened,
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var wrongKey = CreateRsaKey("rsa-2");
        await Assert.ThrowsAsync<JoseIntegrityException>(async () =>
            await JoseSerializer.DecodeAsync(token, wrongKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Parse_WhenFirstSignatureIsNotAnObject_ThrowsJoseException()
    {
        var credentials = RsaSigningCredentials("rsa-1");
        var options = new JoseSigningParameters(new JoseSignatureParameters(credentials))
        {
            Format = JoseSerializationFormat.General,
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // Parsing reads the first signature's headers into the token's header, before any key is used.
        var tamperedToken = EditToken(token, static root =>
            Assert
                .IsType<JsonArray>(root[JoseClaimNames.Json.Signatures])
                .Insert(0, JsonValue.Create(42))
        );

        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(tamperedToken));

        Assert.Equal(
            "Each element of the 'signatures' member must be a JSON object.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenAnEarlierSignatureIsNotAnObject_ThrowsJoseException()
    {
        var otherCredentials = RsaSigningCredentials("rsa-1");
        var credentials = HmacSigningCredentials("hmac-1");
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            Signatures =
            [
                new JoseSignatureParameters(otherCredentials),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // The signature loop tries the signatures in order and skips the first, which the key doesn't verify, so it
        // reaches the element inserted after it before the signature the key verifies.
        var tamperedToken = EditToken(token, static root =>
            Assert
                .IsType<JsonArray>(root[JoseClaimNames.Json.Signatures])
                .Insert(1, JsonValue.Create(42))
        );

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(
                tamperedToken,
                credentials.SecretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "Each element of the 'signatures' member must be a JSON object.",
            exception.Message
        );
    }

    [Fact]
    public async Task VerifyJws_WhenAnEarlierSignatureIsNotAnObject_ThrowsJoseException()
    {
        var otherCredentials = RsaSigningCredentials("rsa-1");
        var credentials = HmacSigningCredentials("hmac-1");
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            DetachPayload = true,
            Signatures =
            [
                new JoseSignatureParameters(otherCredentials),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // The detached-payload loop tries the signatures in order and skips the first, which the key doesn't verify,
        // so it reaches the element inserted after it before the signature the key verifies.
        var tamperedToken = EditToken(token, static root =>
            Assert
                .IsType<JsonArray>(root[JoseClaimNames.Json.Signatures])
                .Insert(1, JsonValue.Create(42))
        );

        var exception = Assert.Throws<JoseException>(() =>
            JoseSerializer.VerifyJws(tamperedToken, credentials.SecretKey, Payload.AsSpan())
        );

        Assert.Equal(
            "Each element of the 'signatures' member must be a JSON object.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenEarlierSignatureVerificationFails_ReturnsThePayload()
    {
        var credentials = HmacSigningCredentials("hmac-1");
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            Signatures =
            [
                new JoseSignatureParameters(EcdsaSigningCredentials("ecc-1")),
                new JoseSignatureParameters(RsaSigningCredentials("rsa-1")),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // The ES256 signature fails with a JoseInvalidAlgorithmException, since the key is not an EC key, and the RS256
        // signature, whose value is made malformed here, with a JoseException: the decode skips both for the signature
        // the key verifies.
        var tamperedToken = EditToken(token, static root =>
            Assert.IsType<JsonObject>(
                Assert.IsType<JsonArray>(root[JoseClaimNames.Json.Signatures])[1]
            )[JoseClaimNames.Json.Signature] = "not base64url!"
        );

        var decoded = await JoseSerializer.DecodeAsync(
            tamperedToken,
            credentials.SecretKey,
            CancellationToken.None
        );

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task DecodeAsync_WhenSignatureVerificationThrowsIOException_Propagates()
    {
        var credentials = HmacSigningCredentials("hmac-1");
        var unreachableCredentials = new JoseSigningCredentials(
            credentials.SecretKey,
            GetSignatureAlgorithm(FailingSignatureAlgorithm.UnreachableName)
        );
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            Signatures =
            [
                new JoseSignatureParameters(unreachableCredentials),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        // The failure says nothing about the first signature, so it ends the decode instead of moving on to the
        // signature the key verifies.
        await Assert.ThrowsAsync<IOException>(async () =>
            await JoseSerializer.DecodeAsync(token, credentials.SecretKey, CancellationToken.None)
        );
    }

    [Fact]
    public async Task VerifyJws_WhenSignatureVerificationThrowsIOException_Propagates()
    {
        var credentials = HmacSigningCredentials("hmac-1");
        var unreachableCredentials = new JoseSigningCredentials(
            credentials.SecretKey,
            GetSignatureAlgorithm(FailingSignatureAlgorithm.UnreachableName)
        );
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            DetachPayload = true,
            Signatures =
            [
                new JoseSignatureParameters(unreachableCredentials),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        // The failure says nothing about the first signature, so it ends the verification instead of moving on to the
        // signature the key verifies.
        Assert.Throws<IOException>(() =>
            JoseSerializer.VerifyJws(token, credentials.SecretKey, Payload.AsSpan())
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenEarlierSignatureVerificationThrowsCryptographicException_ReturnsThePayload()
    {
        var credentials = HmacSigningCredentials("hmac-1");
        var refusingCredentials = new JoseSigningCredentials(
            credentials.SecretKey,
            GetSignatureAlgorithm(FailingSignatureAlgorithm.RefusingName)
        );
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            Signatures =
            [
                new JoseSignatureParameters(refusingCredentials),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        // A CryptographicException says that the first signature can't be checked, so the decode skips it for the
        // signature the key verifies.
        var decoded = await JoseSerializer.DecodeAsync(
            token,
            credentials.SecretKey,
            CancellationToken.None
        );

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task VerifyJws_WhenEarlierSignatureVerificationThrowsCryptographicException_Verifies()
    {
        var credentials = HmacSigningCredentials("hmac-1");
        var refusingCredentials = new JoseSigningCredentials(
            credentials.SecretKey,
            GetSignatureAlgorithm(FailingSignatureAlgorithm.RefusingName)
        );
        var options = new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            DetachPayload = true,
            Signatures =
            [
                new JoseSignatureParameters(refusingCredentials),
                new JoseSignatureParameters(credentials),
            ],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        // A CryptographicException says that the first signature can't be checked, so the verification skips it for
        // the signature the key verifies, and returns without an exception.
        JoseSerializer.VerifyJws(token, credentials.SecretKey, Payload.AsSpan());
    }

    [Fact]
    public async Task DecodeAsync_WhenTheSignatureHasNoProtectedHeader_ReturnsThePayload()
    {
        var secretKey = CreateRfc7520HmacKey();

        var decoded = await JoseSerializer.DecodeAsync(
            Rfc7520Section47Jws,
            secretKey,
            CancellationToken.None
        );

        Assert.Equal(Rfc7520Payload, decoded);
    }

    [Fact]
    public void VerifyJws_WhenTheSignatureHasNoProtectedHeader_Verifies()
    {
        var secretKey = CreateRfc7520HmacKey();
        var token = EditToken(Rfc7520Section47Jws, static root =>
            root.Remove(JoseClaimNames.Json.Payload)
        );

        JoseSerializer.VerifyJws(token, secretKey, Rfc7520Payload.AsSpan());
    }

    #endregion

    #region JWE JSON

    private JoseRecipientParameters RsaRecipient(string keyId) =>
        new(
            new JoseKeyManagementCredentials(
                CreateRsaKey(keyId),
                GetKeyManagementAlgorithm(AlgorithmNames.KeyManagement.RsaOaep)
            )
        );

    private JoseRecipientParameters AesKwRecipient(string keyId) =>
        new(
            new JoseKeyManagementCredentials(
                CreateSymmetricKey(keyId, 256),
                GetKeyManagementAlgorithm(AlgorithmNames.KeyManagement.Aes256)
            )
        );

    [Fact]
    public async Task EncodeJwe_FlattenedSingleRecipient_RoundTrips()
    {
        var recipient = RsaRecipient("rsa-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [recipient],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        var root = jsonElement;
        Assert.True(root.TryGetProperty("protected", out _));
        Assert.True(root.TryGetProperty("encrypted_key", out _));
        Assert.True(root.TryGetProperty("iv", out _));
        Assert.True(root.TryGetProperty("ciphertext", out _));
        Assert.True(root.TryGetProperty("tag", out _));
        Assert.False(root.TryGetProperty("recipients", out _));

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            recipient.KeyManagementCredentials.SecretKey,
            CancellationToken.None
        );
        var header = parsed.Header;
        Assert.Equal(Payload, decoded);
        Assert.Equal("RSA-OAEP", header.GetProperty("alg").GetString());
        Assert.Equal("A256GCM", header.GetProperty("enc").GetString());
    }

    [Fact]
    public async Task EncodeJwe_GeneralMultipleRecipients_RoundTripsWithEachKey()
    {
        var rsa = RsaRecipient("rsa-1");
        var aes = AesKwRecipient("aes-1");

        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            Recipients = [rsa, aes],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        Assert.Equal(2, jsonElement.GetProperty("recipients").GetArrayLength());

        Assert.Equal(
            Payload,
            await JoseSerializer.DecodeAsync(
                token,
                rsa.KeyManagementCredentials.SecretKey,
                CancellationToken.None
            )
        );
        Assert.Equal(
            Payload,
            await JoseSerializer.DecodeAsync(
                token,
                aes.KeyManagementCredentials.SecretKey,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task EncodeJwe_GeneralMultipleRecipients_GeneratesNewContentKeyEachTime()
    {
        var encryptionAlgorithm = GetAuthenticatedEncryptionAlgorithm(
            AlgorithmNames.AuthenticatedEncryption.Aes256Gcm
        );

        var options = new JoseEncryptionParameters(encryptionAlgorithm)
        {
            Format = JoseSerializationFormat.General,
            Recipients = [AesKwRecipient("aes-1"), AesKwRecipient("aes-2")],
        };

        var firstToken = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        var secondToken = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        // A256KW wraps deterministically, so equal encrypted keys would mean an equal content key
        var firstEncryptedKey = JsonElement
            .Parse(firstToken)
            .GetProperty("recipients")[0]
            .GetProperty("encrypted_key")
            .GetString();
        var secondEncryptedKey = JsonElement
            .Parse(secondToken)
            .GetProperty("recipients")[0]
            .GetProperty("encrypted_key")
            .GetString();
        Assert.NotEqual(firstEncryptedKey, secondEncryptedKey);
    }

    [Fact]
    public async Task EncodeJws_WhenTheCallersHeadersChangeAfterTheParametersAreBuilt_WritesTheHeadersAsSet()
    {
        var protectedHeaders = new Dictionary<string, object> { ["foo"] = "bar" };
        var unprotectedHeaders = new Dictionary<string, object> { ["baz"] = "qux" };
        var signature = new JoseSignatureParameters(HmacSigningCredentials("hmac-1"))
        {
            ProtectedHeaders = protectedHeaders,
            UnprotectedHeaders = unprotectedHeaders,
        };
        var options = new JoseSigningParameters(signature)
        {
            Format = JoseSerializationFormat.Flattened,
        };
        protectedHeaders.Add("late-protected", "x");
        unprotectedHeaders.Add("late-unprotected", "x");

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var header = JoseSerializer.Parse(token).Header;
        Assert.False(
            header.TryGetProperty("late-protected", out _),
            "A header holds a member added after the options were built."
        );
        Assert.False(
            header.TryGetProperty("late-unprotected", out _),
            "A header holds a member added after the options were built."
        );
    }

    [Fact]
    public async Task EncodeJwe_WhenTheCallersHeadersChangeAfterTheParametersAreBuilt_WritesTheHeadersAsSet()
    {
        var sharedHeaders = new Dictionary<string, object> { ["foo"] = "bar" };
        var recipientHeaders = new Dictionary<string, object> { ["baz"] = "qux" };
        var recipient = new JoseRecipientParameters(
            AesKwRecipient("aes-1").KeyManagementCredentials
        )
        {
            Headers = recipientHeaders,
        };
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            SharedUnprotectedHeaders = sharedHeaders,
            Recipients = [recipient],
        };
        sharedHeaders.Add("late-shared", "x");
        recipientHeaders.Add("late-recipient", "x");

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        Assert.False(
            jsonElement.GetProperty("unprotected").TryGetProperty("late-shared", out _),
            "A header holds a member added after the options were built."
        );
        Assert.False(
            jsonElement.GetProperty("header").TryGetProperty("late-recipient", out _),
            "A header holds a member added after the options were built."
        );
    }

    [Theory]
    [InlineData(JoseSerializationFormat.Flattened, true)]
    [InlineData(JoseSerializationFormat.Flattened, false)]
    [InlineData(JoseSerializationFormat.General, true)]
    [InlineData(JoseSerializationFormat.General, false)]
    public async Task EncodeJwe_WhenAnUnprotectedHeaderNamesZip_ThrowsJoseException(
        JoseSerializationFormat format,
        bool inShared
    )
    {
        var header = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.Zip] = AlgorithmNames.Compression.Deflate,
        };
        var recipient = new JoseRecipientParameters(
            AesKwRecipient("aes-1").KeyManagementCredentials
        )
        {
            Headers = inShared ? null : header,
        };
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = format,
            SharedUnprotectedHeaders = inShared ? header : null,
            Recipients = [recipient],
        };

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );

        Assert.Equal(
            "The JWE would name 'zip' in a header the caller gives; the serializer writes 'zip' from CompressionAlgorithm alone.",
            exception.Message
        );
    }

    /// <summary>
    /// A <c>zip</c> in a header the caller gives for the protected header, which the compact serialization also folds
    /// the recipient's header into, is refused in every serialization, with or without a compression algorithm: the
    /// serializer writes <c>zip</c> from the compression algorithm alone, so a token never claims a compression its
    /// payload lacks.
    /// </summary>
    [Theory]
    [InlineData(JoseSerializationFormat.Compact, false, false)]
    [InlineData(JoseSerializationFormat.Compact, true, false)]
    [InlineData(JoseSerializationFormat.Compact, false, true)]
    [InlineData(JoseSerializationFormat.Flattened, false, false)]
    [InlineData(JoseSerializationFormat.General, false, true)]
    public async Task EncodeJwe_WhenTheCallersProtectedHeaderNamesZip_ThrowsJoseException(
        JoseSerializationFormat format,
        bool inRecipient,
        bool compresses
    )
    {
        var header = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.Zip] = AlgorithmNames.Compression.Deflate,
        };
        var recipient = new JoseRecipientParameters(
            AesKwRecipient("aes-1").KeyManagementCredentials
        )
        {
            Headers = inRecipient ? header : null,
        };
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = format,
            CompressionAlgorithm = compresses
                ? GetCompressionAlgorithm(AlgorithmNames.Compression.Deflate)
                : null,
            ProtectedHeaders = inRecipient ? null : header,
            Recipients = [recipient],
        };

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );

        Assert.Equal(
            "The JWE would name 'zip' in a header the caller gives; the serializer writes 'zip' from CompressionAlgorithm alone.",
            exception.Message
        );
    }

    [Theory]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    public async Task EncodeJwe_WhenTwoHeadersShareAName_ThrowsJoseException(
        bool inProtected,
        bool inShared,
        bool inRecipient
    )
    {
        var header = new Dictionary<string, object> { ["foo"] = "bar" };
        var recipient = new JoseRecipientParameters(
            AesKwRecipient("aes-1").KeyManagementCredentials
        )
        {
            Headers = inRecipient ? header : null,
        };
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            ProtectedHeaders = inProtected ? header : null,
            SharedUnprotectedHeaders = inShared ? header : null,
            Recipients = [recipient],
        };

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );

        Assert.Equal(
            "The 'foo' header parameter is in more than one header of the JOSE JSON serialization, whose headers must not share a name.",
            exception.Message
        );
    }

    [Fact]
    public async Task EncodeJwe_WithSharedUnprotectedHeaderAndAad_RoundTrips()
    {
        var recipient = RsaRecipient("rsa-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            SharedUnprotectedHeaders = new Dictionary<string, object> { ["foo"] = "bar" },
            AdditionalAuthenticatedData = "extra-aad"u8.ToArray(),
            Recipients = [recipient],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var jsonElement = JsonElement.Parse(token);
        Assert.True(jsonElement.TryGetProperty("aad", out _));
        Assert.Equal("bar", jsonElement.GetProperty("unprotected").GetProperty("foo").GetString());

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            recipient.KeyManagementCredentials.SecretKey,
            CancellationToken.None
        );
        var header = parsed.Header;
        Assert.Equal(Payload, decoded);
        Assert.Equal("bar", header.GetProperty("foo").GetString());
    }

    [Fact]
    public async Task EncodeJwe_WithCompression_RoundTrips()
    {
        var recipient = RsaRecipient("rsa-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            CompressionAlgorithm = GetCompressionAlgorithm(AlgorithmNames.Compression.Deflate),
            Recipients = [recipient],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var parsed = JoseSerializer.Parse(token);
        var decoded = await JoseSerializer.DecodeAsync(
            parsed,
            recipient.KeyManagementCredentials.SecretKey,
            CancellationToken.None
        );
        var header = parsed.Header;
        Assert.Equal(Payload, decoded);
        Assert.Equal("DEF", header.GetProperty("zip").GetString());
    }

    [Fact]
    public async Task EncodeJwe_DirectAlgorithmFlattened_RoundTrips()
    {
        var key = CreateSymmetricKey("dir-1", 256);
        var recipient = new JoseRecipientParameters(
            new JoseKeyManagementCredentials(
                key,
                GetKeyManagementAlgorithm(AlgorithmNames.KeyManagement.Direct)
            )
        );

        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [recipient],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        Assert.Equal(Payload, await JoseSerializer.DecodeAsync(token, key, CancellationToken.None));
    }

    [Fact]
    public async Task EncodeJwe_CompactFormatWithMultipleRecipients_Throws()
    {
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Compact,
            Recipients = [RsaRecipient("rsa-1"), AesKwRecipient("aes-1")],
        };

        await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );
    }

    [Fact]
    public async Task EncodeJwe_MultipleRecipientsWithDirectAlgorithm_Throws()
    {
        var directRecipient = new JoseRecipientParameters(
            new JoseKeyManagementCredentials(
                CreateSymmetricKey("dir-1", 256),
                GetKeyManagementAlgorithm(AlgorithmNames.KeyManagement.Direct)
            )
        );

        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            Recipients = [RsaRecipient("rsa-1"), directRecipient],
        };

        await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.CreateEncoder(options).EncodeAsync(Payload, CancellationToken.None)
        );
    }

    [Fact]
    public async Task DecodeJwe_WrongKey_Throws()
    {
        var recipient = RsaRecipient("rsa-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [recipient],
        };

        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);

        var wrongKey = CreateRsaKey("rsa-2");
        await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(token, wrongKey, CancellationToken.None)
        );
    }

    [Theory]
    [InlineData(JoseClaimNames.Json.Unprotected)]
    [InlineData(JoseClaimNames.Json.Header)]
    public async Task DecodeAsync_WhenUnprotectedHeaderNamesZip_ThrowsJoseException(
        string memberName
    )
    {
        var recipient = AesKwRecipient("aes-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [recipient],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        var tamperedToken = AddZipToUnprotectedHeader(token, memberName);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(
                tamperedToken,
                recipient.KeyManagementCredentials.SecretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "The JWE names 'zip' in an unprotected header; 'zip' may occur only in the protected header.",
            exception.Message
        );
    }

    [Fact]
    public async Task Parse_WhenTheSharedUnprotectedHeaderNamesAProtectedParameter_ThrowsJoseException()
    {
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [AesKwRecipient("aes-1")],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        var tamperedToken = EditToken(token, static root =>
            root[JoseClaimNames.Json.Unprotected] = new JsonObject
            {
                [JoseClaimNames.Header.Enc] = AlgorithmNames.AuthenticatedEncryption.Aes128Gcm,
            }
        );

        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(tamperedToken));

        Assert.Equal(
            "The 'enc' header parameter is in more than one header of the JOSE JSON serialization, whose headers must not share a name.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenALaterRecipientIsNotAnObject_ReturnsThePayload()
    {
        var recipient = AesKwRecipient("aes-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            Recipients = [recipient],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // The zip check reads every recipient before any key is used, while the recipient loop returns at the first
        // recipient the key decrypts, so only the zip check reaches the element appended after it.
        var tamperedToken = EditToken(token, static root =>
            Assert.IsType<JsonArray>(root[JoseClaimNames.Json.Recipients]).Add(JsonValue.Create(42))
        );

        var decoded = await JoseSerializer.DecodeAsync(
            tamperedToken,
            recipient.KeyManagementCredentials.SecretKey,
            CancellationToken.None
        );

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task DecodeAsync_WhenSharedUnprotectedHeaderIsNotAnObject_ReturnsThePayload()
    {
        var recipient = AesKwRecipient("aes-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [recipient],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        var tamperedToken = EditToken(token, static root =>
            root[JoseClaimNames.Json.Unprotected] = JsonValue.Create("not an object")
        );

        var decoded = await JoseSerializer.DecodeAsync(
            tamperedToken,
            recipient.KeyManagementCredentials.SecretKey,
            CancellationToken.None
        );

        Assert.Equal(Payload, decoded);
    }

    [Fact]
    public async Task DecodeAsync_WhenRecipientHeaderIsNotAnObject_ThrowsJoseEncryptionException()
    {
        var recipient = AesKwRecipient("aes-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.Flattened,
            Recipients = [recipient],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // The recipient's header holds its 'alg', so a header that is no object leaves the recipient without one.
        var tamperedToken = EditToken(token, static root =>
            root[JoseClaimNames.Json.Header] = JsonValue.Create("not an object")
        );

        var exception = await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(
                tamperedToken,
                recipient.KeyManagementCredentials.SecretKey,
                CancellationToken.None
            )
        );

        var innerException = Assert.IsType<JoseException>(exception.InnerException);
        Assert.Equal("The JWE header is missing the 'alg' field.", innerException.Message);
    }

    [Fact]
    public async Task Parse_WhenFirstRecipientIsNotAnObject_ThrowsJoseException()
    {
        var recipient = AesKwRecipient("aes-1");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            Recipients = [recipient],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // Parsing reads the first recipient's header into the token's header, before any key is used.
        var tamperedToken = EditToken(token, static root =>
            Assert
                .IsType<JsonArray>(root[JoseClaimNames.Json.Recipients])
                .Insert(0, JsonValue.Create(42))
        );

        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(tamperedToken));

        Assert.Equal(
            "Each element of the 'recipients' member must be a JSON object.",
            exception.Message
        );
    }

    [Fact]
    public async Task DecodeAsync_WhenAnEarlierRecipientIsNotAnObject_ThrowsJoseException()
    {
        var otherRecipient = AesKwRecipient("aes-1");
        var recipient = AesKwRecipient("aes-2");
        var options = new JoseEncryptionParameters(
            GetAuthenticatedEncryptionAlgorithm(AlgorithmNames.AuthenticatedEncryption.Aes256Gcm)
        )
        {
            Format = JoseSerializationFormat.General,
            Recipients = [otherRecipient, recipient],
        };
        var token = await JoseSerializer
            .CreateEncoder(options)
            .EncodeAsync(Payload, CancellationToken.None);
        // The recipient loop tries the recipients in order and skips the first, which the key doesn't decrypt, so it
        // reaches the element inserted after it before the recipient the key decrypts.
        var tamperedToken = EditToken(token, static root =>
            Assert
                .IsType<JsonArray>(root[JoseClaimNames.Json.Recipients])
                .Insert(1, JsonValue.Create(42))
        );

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(
                tamperedToken,
                recipient.KeyManagementCredentials.SecretKey,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "Each element of the 'recipients' member must be a JSON object.",
            exception.Message
        );
    }

    #endregion
}
