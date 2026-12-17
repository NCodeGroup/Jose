// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;

namespace NCode.Jose.Tests.SpecificationExamples;

/// <summary>
/// Proves JWE against the examples RFC 7516, RFC 7517 and RFC 7520 publish: each serialization decrypts as published
/// with each of its example's keys to the published plaintext and fails once its authentication tag is altered; the
/// published content encryption key and initialization vector encrypt the plaintext to the published ciphertext and
/// authentication tag wherever the example doesn't compress it; and AES Key Wrap wraps the published content encryption
/// key to the published encrypted key.
/// </summary>
public sealed class JweSpecificationExampleTests : IAsyncLifetime
{
    /// <summary>
    /// The name <see cref="SpecificationExample.Forms"/> gives the form of a serialization in the JWE Compact
    /// Serialization.
    /// </summary>
    private const string CompactForm = "compact";

    /// <summary>
    /// Gets the key management algorithms whose encrypted key follows from the key and the content encryption key
    /// alone, the AES Key Wrap ones, so wrapping a published content encryption key reproduces its published encrypted
    /// key.
    /// </summary>
    private static string[] DeterministicKeyManagementAlgorithms { get; } =
    [
        AlgorithmNames.KeyManagement.Aes128,
        AlgorithmNames.KeyManagement.Aes192,
        AlgorithmNames.KeyManagement.Aes256,
    ];

    /// <summary>
    /// Gets each serialization of the JWE examples, by its data file and its form, with each of the example's keys by
    /// its index.
    /// </summary>
    public static TheoryData<string, string, int> GetSerializations()
    {
        var data = new TheoryData<string, string, int>();
        foreach (var (example, form, _) in EnumerateSerializations())
        {
            for (var key = 0; key < example.Keys.Count; key++)
                data.Add(example.FileName, form, key);
        }

        return data;
    }

    /// <summary>
    /// Gets each serialization of the JWE examples whose protected header names no <c>zip</c>, by its data file and its
    /// form.
    /// </summary>
    public static TheoryData<string, string> GetUncompressedSerializations()
    {
        var data = new TheoryData<string, string>();
        foreach (var (example, form, token) in EnumerateSerializations())
        {
            var encodedProtectedHeader = ReadSharedMembers(token, form).ProtectedHeader;
            if (ReadHeaderParameter(JoseClaimNames.Header.Zip, encodedProtectedHeader) is null)
                data.Add(example.FileName, form);
        }

        return data;
    }

    /// <summary>
    /// Gets each recipient whose key management algorithm is AES Key Wrap, by its example's data file, its
    /// serialization's form and its index in that serialization.
    /// </summary>
    public static TheoryData<string, string, int> GetKeyWrapRecipients()
    {
        var data = new TheoryData<string, string, int>();
        foreach (var (example, form, token) in EnumerateSerializations())
        {
            var recipients = ReadRecipients(token, form);
            for (var index = 0; index < recipients.Count; index++)
            {
                if (DeterministicKeyManagementAlgorithms.Contains(recipients[index].Algorithm))
                    data.Add(example.FileName, form, index);
            }
        }

        return data;
    }

    /// <summary>
    /// Lists each serialization of the JWE examples, with its example and its form, reading each data file once.
    /// </summary>
    private static IEnumerable<(
        SpecificationExample Example,
        string Form,
        string Token
    )> EnumerateSerializations()
    {
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (!example.IsEncrypted)
                continue;

            foreach (var form in SpecificationExample.Forms)
            {
                if (example.GetSerialization(form) is { } token)
                    yield return (example, form, token);
            }
        }
    }

    /// <summary>
    /// Loads an example and its serialization in the given form.
    /// </summary>
    private static (SpecificationExample Example, string Token) LoadSerialization(
        string example,
        string form
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var token = specificationExample.GetSerialization(form);
        Assert.NotNull(token);
        return (specificationExample, token);
    }

    /// <summary>
    /// Reads the members every recipient of a serialization shares, each as published: its encoded protected header,
    /// empty when it has none, its encoded additional authenticated data, <see langword="null"/> when it has none, and
    /// its encoded initialization vector, ciphertext and authentication tag.
    /// </summary>
    private static (
        string ProtectedHeader,
        string? AdditionalAuthenticatedData,
        string InitializationVector,
        string Ciphertext,
        string AuthenticationTag
    ) ReadSharedMembers(string token, string form)
    {
        if (form == CompactForm)
        {
            var segments = token.Split('.');
            return (segments[0], null, segments[2], segments[3], segments[4]);
        }

        var root = JsonElement.Parse(token);
        return (
            GetString(root, JoseClaimNames.Json.Protected) ?? "",
            GetString(root, JoseClaimNames.Json.Aad),
            GetString(root, JoseClaimNames.Json.Iv) ?? "",
            GetString(root, JoseClaimNames.Json.Ciphertext) ?? "",
            GetString(root, JoseClaimNames.Json.Tag) ?? ""
        );
    }

    /// <summary>
    /// Reads each recipient of a serialization: the <c>alg</c> and the <c>enc</c> its headers name, and its encoded
    /// encrypted key, empty when it has none. A JSON serialization without a <c>recipients</c> member, a flattened one
    /// or the general ones RFC 7520 §5.5 and §5.6 give, is its own one recipient.
    /// </summary>
    private static List<(string Algorithm, string Encryption, string EncryptedKey)> ReadRecipients(
        string token,
        string form
    )
    {
        if (form == CompactForm)
        {
            var segments = token.Split('.');
            return
            [
                (
                    ReadHeaderParameter(JoseClaimNames.Header.Alg, segments[0]) ?? "",
                    ReadHeaderParameter(JoseClaimNames.Header.Enc, segments[0]) ?? "",
                    segments[1]
                ),
            ];
        }

        var root = JsonElement.Parse(token);
        var encodedProtectedHeader = GetString(root, JoseClaimNames.Json.Protected) ?? "";
        var sharedHeader = root.TryGetProperty(JoseClaimNames.Json.Unprotected, out var unprotected)
            ? unprotected
            : default;
        JsonElement[] recipients = root.TryGetProperty(
            JoseClaimNames.Json.Recipients,
            out var recipientsElement
        )
            ? [.. recipientsElement.EnumerateArray()]
            : [root];
        return
        [
            .. recipients.Select(recipient =>
            {
                var recipientHeader = recipient.TryGetProperty(
                    JoseClaimNames.Json.Header,
                    out var header
                )
                    ? header
                    : default;
                return (
                    ReadHeaderParameter(
                        JoseClaimNames.Header.Alg,
                        encodedProtectedHeader,
                        sharedHeader,
                        recipientHeader
                    ) ?? "",
                    ReadHeaderParameter(
                        JoseClaimNames.Header.Enc,
                        encodedProtectedHeader,
                        sharedHeader,
                        recipientHeader
                    ) ?? "",
                    GetString(recipient, JoseClaimNames.Json.EncryptedKey) ?? ""
                );
            }),
        ];
    }

    /// <summary>
    /// Reads a header parameter from a JWE's protected header, then from each of its unprotected headers in the order
    /// given, or <see langword="null"/> when none of them names it.
    /// </summary>
    private static string? ReadHeaderParameter(
        string name,
        string encodedProtectedHeader,
        params IEnumerable<JsonElement> unprotectedHeaders
    )
    {
        if (encodedProtectedHeader.Length > 0)
        {
            var protectedHeader = JsonElement.Parse(
                BinaryTextEncoding.DecodeToArray(
                    encodedProtectedHeader,
                    BinaryTextFormat.Base64UrlStrict
                )
            );
            if (protectedHeader.TryGetProperty(name, out var value))
                return value.GetString();
        }

        foreach (var header in unprotectedHeaders)
        {
            if (
                header.ValueKind == JsonValueKind.Object
                && header.TryGetProperty(name, out var value)
            )
                return value.GetString();
        }

        return null;
    }

    /// <summary>
    /// Gets the value of a JSON object's string member, or <see langword="null"/> when it has none.
    /// </summary>
    private static string? GetString(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) ? value.GetString() : null;

    /// <summary>
    /// Replaces a serialization's authentication tag with one whose first bit is flipped.
    /// </summary>
    private static string AlterAuthenticationTag(string token, string form)
    {
        var encodedTag = ReadSharedMembers(token, form).AuthenticationTag;
        var tag = BinaryTextEncoding.DecodeToArray(encodedTag, BinaryTextFormat.Base64UrlStrict);
        tag[0] ^= 0x01;
        var alteredTag = BinaryTextEncoding.EncodeToString(tag, BinaryTextFormat.Base64UrlStrict);
        if (form == CompactForm)
        {
            var segments = token.Split('.');
            segments[4] = alteredTag;
            return string.Join('.', segments);
        }

        var root = Assert.IsType<JsonObject>(JsonNode.Parse(token));
        root[JoseClaimNames.Json.Tag] = alteredTag;
        return root.ToJsonString();
    }

    /// <summary>
    /// Gets the services the tests resolve the JOSE library and the key model from.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Initializes the services with the key model and the JOSE library.
    /// </summary>
    public JweSpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    /// <summary>
    /// Gets the JOSE serializer that decrypts the serializations.
    /// </summary>
    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    /// <summary>
    /// Gets the factory that creates a secret key from a JWK's members.
    /// </summary>
    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    /// <summary>
    /// Gets the algorithms the JOSE library registers.
    /// </summary>
    private IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    /// <summary>
    /// Completes at once: the services are built in the constructor.
    /// </summary>
    public Task InitializeAsync() => Task.CompletedTask;

    /// <summary>
    /// Disposes the services.
    /// </summary>
    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    #region DecodeAsync Tests

    [Theory]
    [MemberData(nameof(GetSerializations))]
    public async Task DecodeAsync_WhenTheSerializationIsPublished_WritesThePublishedPlaintext(
        string example,
        string form,
        int key
    )
    {
        var (specificationExample, token) = LoadSerialization(example, form);
        var secretKey = SpecificationExample.CreateKey(
            SecretKeyFactory,
            specificationExample.Keys[key]
        );
        var plaintext = BufferFactory.CreateArrayBufferWriter<byte>();

        await JoseSerializer.DecodeAsync(
            JoseSerializer.Parse(token),
            secretKey,
            plaintext,
            CancellationToken.None
        );

        Assert.Equal(specificationExample.Plaintext, plaintext.WrittenSpan.ToArray());
    }

    [Theory]
    [MemberData(nameof(GetSerializations))]
    public async Task DecodeAsync_WhenThePublishedTagIsAltered_ThrowsJoseEncryptionException(
        string example,
        string form,
        int key
    )
    {
        var (specificationExample, token) = LoadSerialization(example, form);
        var secretKey = SpecificationExample.CreateKey(
            SecretKeyFactory,
            specificationExample.Keys[key]
        );
        var alteredToken = AlterAuthenticationTag(token, form);

        await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await JoseSerializer.DecodeAsync(alteredToken, secretKey, CancellationToken.None)
        );
    }

    #endregion

    #region Encrypt Tests

    [Theory]
    [MemberData(nameof(GetUncompressedSerializations))]
    public void Encrypt_WhenTheCekAndIvArePublished_ProducesThePublishedCiphertextAndTag(
        string example,
        string form
    )
    {
        var (specificationExample, token) = LoadSerialization(example, form);
        var published = ReadSharedMembers(token, form);
        var encryption = ReadRecipients(token, form)[0].Encryption;
        Assert.True(
            Algorithms.TryGetAuthenticatedEncryptionAlgorithm(encryption, out var algorithm)
        );
        var plaintext = specificationExample.Plaintext;
        var associatedData = SecureEncoding.ASCII.GetBytes(
            published.AdditionalAuthenticatedData is null
                ? published.ProtectedHeader
                : $"{published.ProtectedHeader}.{published.AdditionalAuthenticatedData}"
        );
        var initializationVector = BinaryTextEncoding.DecodeToArray(
            published.InitializationVector,
            BinaryTextFormat.Base64UrlStrict
        );
        var ciphertext = new byte[algorithm.GetCipherTextSizeBytes(plaintext.Length)];
        var authenticationTag = new byte[algorithm.AuthenticationTagSizeBytes];

        algorithm.Encrypt(
            specificationExample.ContentEncryptionKey,
            initializationVector,
            plaintext,
            associatedData,
            ciphertext,
            authenticationTag
        );

        Assert.Equal(
            (published.Ciphertext, published.AuthenticationTag),
            (
                BinaryTextEncoding.EncodeToString(ciphertext, BinaryTextFormat.Base64UrlStrict),
                BinaryTextEncoding.EncodeToString(
                    authenticationTag,
                    BinaryTextFormat.Base64UrlStrict
                )
            )
        );
    }

    #endregion

    #region WrapKey Tests

    [Theory]
    [MemberData(nameof(GetKeyWrapRecipients))]
    public void WrapKey_WhenTheAlgorithmIsAesKeyWrap_ProducesThePublishedEncryptedKey(
        string example,
        string form,
        int recipient
    )
    {
        var (specificationExample, token) = LoadSerialization(example, form);
        var published = ReadRecipients(token, form)[recipient];
        Assert.True(
            Algorithms.TryGetKeyManagementAlgorithm(published.Algorithm, out var algorithm)
        );
        var secretKey = specificationExample
            .Keys.Select(jwk => SpecificationExample.CreateKey(SecretKeyFactory, jwk))
            .First(algorithm.IsKeyCompatible);
        var encryptedKey = BufferFactory.CreateArrayBufferWriter<byte>();

        algorithm.WrapKey(
            secretKey,
            new Dictionary<string, object>(),
            specificationExample.ContentEncryptionKey,
            encryptedKey
        );

        Assert.Equal(
            published.EncryptedKey,
            BinaryTextEncoding.EncodeToString(
                encryptedKey.WrittenSpan,
                BinaryTextFormat.Base64UrlStrict
            )
        );
    }

    #endregion
}
