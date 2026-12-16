// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

/// <summary>
/// Proves that the JOSE serializer refuses a JWS or JWE in the JSON serialization that carries more signatures than
/// <see cref="JoseSerializerOptions.MaxSignatures"/> or more recipients than
/// <see cref="JoseSerializerOptions.MaxRecipients"/> before any key is used, on every path that reads one.
/// </summary>
public sealed class JoseSerializerJsonLimitsTests : IAsyncLifetime
{
    // Two of each, so the encoder writes a message at the limit, and a test adds an element to make one past it.
    private const int MaxSignatures = 2;
    private const int MaxRecipients = 2;
    private const string Payload = """{"sub":"alice"}""";
    private const string TooManySignaturesMessage =
        "The JWS carries more signatures than the configured maximum.";
    private const string TooManyRecipientsMessage =
        "The JWE carries more recipients than the configured maximum.";

    private ServiceProvider ServiceProvider { get; }

    public JoseSerializerJsonLimitsTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.Configure<JoseSerializerOptions>(options =>
        {
            options.MaxSignatures = MaxSignatures;
            options.MaxRecipients = MaxRecipients;
        });
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    private IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    #region Scaffolding

    private SecretKey CreateSymmetricKey(string keyId)
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        return SecretKeyFactory.CreateSymmetric(new KeyMetadata { KeyId = keyId }, keyBytes);
    }

    // A JWS in the general JSON serialization with one HS256 signature by each key, in order.
    private JoseSigningParameters CreateSigningParameters(
        IReadOnlyList<SecretKey> secretKeys,
        bool detachPayload
    )
    {
        Assert.True(
            Algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.HmacSha256,
                out var algorithm
            )
        );
        List<JoseSignatureParameters> signatures = [];
        foreach (var secretKey in secretKeys)
            signatures.Add(
                new JoseSignatureParameters(new JoseSigningCredentials(secretKey, algorithm))
            );

        return new JoseSigningParameters
        {
            Format = JoseSerializationFormat.General,
            DetachPayload = detachPayload,
            Signatures = signatures,
        };
    }

    // A JWE in the general JSON serialization with one A256KW recipient for each key, in order.
    private JoseEncryptionParameters CreateEncryptionParameters(IReadOnlyList<SecretKey> secretKeys)
    {
        Assert.True(
            Algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.Aes256,
                out var keyManagement
            )
        );
        Assert.True(
            Algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                out var encryption
            )
        );
        List<JoseRecipientParameters> recipients = [];
        foreach (var secretKey in secretKeys)
            recipients.Add(
                new JoseRecipientParameters(
                    new JoseKeyManagementCredentials(secretKey, keyManagement)
                )
            );

        return new JoseEncryptionParameters(encryption)
        {
            Format = JoseSerializationFormat.General,
            Recipients = recipients,
        };
    }

    // Appends a copy of the last element of the named array, as anyone who handles the token in transit can: no
    // signature or authentication tag covers the array.
    private static string AppendCopyOfLastElement(string token, string memberName)
    {
        var root = JsonNode.Parse(token) as JsonObject;
        Assert.NotNull(root);
        var elements = Assert.IsType<JsonArray>(root[memberName]);
        var last = elements[elements.Count - 1];
        Assert.NotNull(last);
        elements.Add(last.DeepClone());
        return root.ToJsonString();
    }

    // Builds the token as a caller may, without Parse, so only the decode's own count can refuse it; its header is
    // the one Parse computes for the token it was made from.
    private static JsonJoseToken CreateJsonJoseToken(
        string protectionType,
        string token,
        JoseToken source
    )
    {
        var root = JsonElement.Parse(token);
        return new JsonJoseToken(
            protectionType,
            JoseSerializationFormat.General,
            token,
            root,
            source.Header
        );
    }

    #endregion

    #region Parse Tests

    [Fact]
    public async Task Parse_WhenTheJwsCarriesMoreSignaturesThanTheMaximum_ThrowsJoseException()
    {
        var parameters = CreateSigningParameters(
            [CreateSymmetricKey("first"), CreateSymmetricKey("second")],
            detachPayload: false
        );
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);
        var tooMany = AppendCopyOfLastElement(token, JoseClaimNames.Json.Signatures);

        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(tooMany));

        Assert.Equal(TooManySignaturesMessage, exception.Message);
    }

    [Fact]
    public async Task Parse_WhenTheJweCarriesMoreRecipientsThanTheMaximum_ThrowsJoseException()
    {
        var parameters = CreateEncryptionParameters([
            CreateSymmetricKey("first"),
            CreateSymmetricKey("second"),
        ]);
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);
        var tooMany = AppendCopyOfLastElement(token, JoseClaimNames.Json.Recipients);

        var exception = Assert.Throws<JoseException>(() => JoseSerializer.Parse(tooMany));

        Assert.Equal(TooManyRecipientsMessage, exception.Message);
    }

    #endregion

    #region DecodeAsync Tests

    [Fact]
    public async Task DecodeAsync_WhenTheJwsCarriesTheMaximumSignatures_ReturnsThePayload()
    {
        var secretKey = CreateSymmetricKey("first");
        var parameters = CreateSigningParameters(
            [secretKey, CreateSymmetricKey("second")],
            detachPayload: false
        );
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);

        var payload = await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None);

        Assert.Equal(Payload, payload);
    }

    // The key verifies the first signature, so without the count the decode would return the payload.
    [Fact]
    public async Task DecodeAsync_WhenTheJwsCarriesMoreSignaturesThanTheMaximum_ThrowsJoseException()
    {
        var secretKey = CreateSymmetricKey("first");
        var parameters = CreateSigningParameters(
            [secretKey, CreateSymmetricKey("second")],
            detachPayload: false
        );
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);
        var tooMany = AppendCopyOfLastElement(token, JoseClaimNames.Json.Signatures);
        var jsonToken = CreateJsonJoseToken(
            JoseProtectionTypes.Jws,
            tooMany,
            JoseSerializer.Parse(token)
        );

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(jsonToken, secretKey, CancellationToken.None)
        );

        Assert.Equal(TooManySignaturesMessage, exception.Message);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheJweCarriesTheMaximumRecipients_ReturnsThePayload()
    {
        var secretKey = CreateSymmetricKey("first");
        var parameters = CreateEncryptionParameters([secretKey, CreateSymmetricKey("second")]);
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);

        var payload = await JoseSerializer.DecodeAsync(token, secretKey, CancellationToken.None);

        Assert.Equal(Payload, payload);
    }

    // The key decrypts the first recipient, so without the count the decode would return the payload.
    [Fact]
    public async Task DecodeAsync_WhenTheJweCarriesMoreRecipientsThanTheMaximum_ThrowsJoseException()
    {
        var secretKey = CreateSymmetricKey("first");
        var parameters = CreateEncryptionParameters([secretKey, CreateSymmetricKey("second")]);
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);
        var tooMany = AppendCopyOfLastElement(token, JoseClaimNames.Json.Recipients);
        var jsonToken = CreateJsonJoseToken(
            JoseProtectionTypes.Jwe,
            tooMany,
            JoseSerializer.Parse(token)
        );

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await JoseSerializer.DecodeAsync(jsonToken, secretKey, CancellationToken.None)
        );

        Assert.Equal(TooManyRecipientsMessage, exception.Message);
    }

    #endregion

    #region VerifyJws Tests

    [Fact]
    public async Task VerifyJws_WhenTheJwsCarriesTheMaximumSignatures_Verifies()
    {
        var secretKey = CreateSymmetricKey("first");
        var parameters = CreateSigningParameters(
            [secretKey, CreateSymmetricKey("second")],
            detachPayload: true
        );
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);

        var exception = Record.Exception(() =>
            JoseSerializer.VerifyJws(token, secretKey, Payload.AsSpan())
        );

        Assert.Null(exception);
    }

    // The key verifies the first signature over the detached payload, so without the count the verification would
    // pass.
    [Fact]
    public async Task VerifyJws_WhenTheJwsCarriesMoreSignaturesThanTheMaximum_ThrowsJoseException()
    {
        var secretKey = CreateSymmetricKey("first");
        var parameters = CreateSigningParameters(
            [secretKey, CreateSymmetricKey("second")],
            detachPayload: true
        );
        var token = await JoseSerializer
            .CreateEncoder(parameters)
            .EncodeAsync(Payload, CancellationToken.None);
        var tooMany = AppendCopyOfLastElement(token, JoseClaimNames.Json.Signatures);
        var jsonToken = CreateJsonJoseToken(
            JoseProtectionTypes.Jws,
            tooMany,
            JoseSerializer.Parse(token)
        );

        var exception = Assert.Throws<JoseException>(() =>
            JoseSerializer.VerifyJws(jsonToken, secretKey, Payload.AsSpan())
        );

        Assert.Equal(TooManySignaturesMessage, exception.Message);
    }

    #endregion

    #region EncodeAsync Tests

    // The encoder writes a JWS at the limit, as the tests above show, and one past it only without the count.
    [Fact]
    public async Task EncodeAsync_WhenTheJwsWouldCarryMoreSignaturesThanTheMaximum_ThrowsJoseException()
    {
        var parameters = CreateSigningParameters(
            [
                CreateSymmetricKey("first"),
                CreateSymmetricKey("second"),
                CreateSymmetricKey("third"),
            ],
            detachPayload: false
        );
        var encoder = JoseSerializer.CreateEncoder(parameters);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await encoder.EncodeAsync(Payload, CancellationToken.None)
        );

        Assert.Equal(
            "The JWS would carry more signatures than the configured maximum.",
            exception.Message
        );
    }

    // The encoder writes a JWE at the limit, as the tests above show, and one past it only without the count.
    [Fact]
    public async Task EncodeAsync_WhenTheJweWouldCarryMoreRecipientsThanTheMaximum_ThrowsJoseException()
    {
        var parameters = CreateEncryptionParameters([
            CreateSymmetricKey("first"),
            CreateSymmetricKey("second"),
            CreateSymmetricKey("third"),
        ]);
        var encoder = JoseSerializer.CreateEncoder(parameters);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await encoder.EncodeAsync(Payload, CancellationToken.None)
        );

        Assert.Equal(
            "The JWE would carry more recipients than the configured maximum.",
            exception.Message
        );
    }

    #endregion
}
