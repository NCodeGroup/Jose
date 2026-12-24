// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Tests.SpecificationExamples;

/// <summary>
/// Proves JWK against the key examples RFC 7517, RFC 7638 and RFC 7520 publish: each public key parses, writes its
/// published members back and, imported into the key model, exports them again; each private or symmetric key is
/// refused as a JSON Web Key, and created in the key model, exports its published public members or its published
/// <c>k</c>; and each published thumbprint is computed again.
/// </summary>
public sealed class JwkSpecificationExampleTests : IAsyncLifetime
{
    /// <summary>
    /// Gets the services the tests resolve the JOSE library and the key model from.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Initializes the services with the key model and the JOSE library.
    /// </summary>
    public JwkSpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    /// <summary>
    /// Gets the catalog of the JSON Web Key projections the JOSE library registers.
    /// </summary>
    private IJsonWebKeyProjectionCatalog JsonWebKeyProjectionCatalog =>
        ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();

    /// <summary>
    /// Gets the catalog of the key types the key model registers.
    /// </summary>
    private ISecretKeyTypeCatalog SecretKeyTypeCatalog =>
        ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();

    /// <summary>
    /// Gets the factory that creates a secret key from a JWK's members.
    /// </summary>
    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    /// <summary>
    /// Completes at once: the services are built in the constructor.
    /// </summary>
    public Task InitializeAsync() => Task.CompletedTask;

    /// <summary>
    /// Disposes the services.
    /// </summary>
    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    /// <summary>
    /// Gets each public key of the key examples, an asymmetric key without a <c>d</c> member, by its data file and its
    /// index.
    /// </summary>
    public static TheoryData<string, int> GetPublicKeys() =>
        GetKeys(jwk => !IsSymmetric(jwk) && !IsPrivate(jwk));

    /// <summary>
    /// Gets each private key of the key examples, an asymmetric key with a <c>d</c> member, by its data file and its
    /// index.
    /// </summary>
    public static TheoryData<string, int> GetPrivateKeys() =>
        GetKeys(jwk => !IsSymmetric(jwk) && IsPrivate(jwk));

    /// <summary>
    /// Gets each symmetric key of the key examples, an <c>oct</c> key, by its data file and its index.
    /// </summary>
    public static TheoryData<string, int> GetSymmetricKeys() => GetKeys(IsSymmetric);

    /// <summary>
    /// Gets each key of the key examples that carries a private member, a private or a symmetric key, by its data file
    /// and its index.
    /// </summary>
    public static TheoryData<string, int> GetKeysWithPrivateMembers() =>
        GetKeys(jwk => IsSymmetric(jwk) || IsPrivate(jwk));

    /// <summary>
    /// Gets the data file of each key example whose keys are all public.
    /// </summary>
    public static TheoryData<string> GetPublicKeySets()
    {
        var data = new TheoryData<string>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (
                example.IsKeyExample
                && example.Keys.All(jwk => !IsSymmetric(jwk) && !IsPrivate(jwk))
            )
                data.Add(fileName);
        }

        return data;
    }

    /// <summary>
    /// Gets the data file of each key example that publishes a thumbprint.
    /// </summary>
    public static TheoryData<string> GetThumbprints()
    {
        var data = new TheoryData<string>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (example.IsKeyExample && example.Thumbprint is not null)
                data.Add(fileName);
        }

        return data;
    }

    #region TryCreateJsonWebKey Tests

    [Theory]
    [MemberData(nameof(GetPublicKeys))]
    public void TryCreateJsonWebKey_WhenTheKeyIsPublic_WritesThePublishedMembersBack(
        string example,
        int key
    )
    {
        var published = LoadKey(example, key);

        var created = JsonWebKeyProjectionCatalog.TryCreateJsonWebKey(
            published,
            out var jsonWebKey,
            out _
        );

        Assert.True(created);
        Assert.NotNull(jsonWebKey);
        Assert.True(
            JsonElement.DeepEquals(published, JsonElement.Parse(jsonWebKey.ToJsonString()))
        );
    }

    [Theory]
    [MemberData(nameof(GetKeysWithPrivateMembers))]
    public void TryCreateJsonWebKey_WhenTheKeyHasPrivateMembers_ThrowsArgumentException(
        string example,
        int key
    )
    {
        var published = LoadKey(example, key);

        var exception = Assert.Throws<ArgumentException>(() =>
            JsonWebKeyProjectionCatalog.TryCreateJsonWebKey(published, out _, out _)
        );

        Assert.Equal("element", exception.ParamName);
        Assert.StartsWith(
            "The JWK carries the private member",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    #endregion

    #region ReadPublicKey Tests

    [Theory]
    [MemberData(nameof(GetPublicKeys))]
    public void ReadPublicKey_WhenTheKeyIsPublic_ImportsAKeyThatExportsThePublishedMembers(
        string example,
        int key
    )
    {
        var published = LoadKey(example, key);
        var projection = GetProjection(published);
        Assert.True(SecretKeyTypeCatalog.TryGet(projection.KeyType, out var descriptor));
        var metadata = new KeyMetadata
        {
            KeyId = GetMember(published, JsonWebKeyParameterNames.KeyId),
            Use = GetMember(published, JsonWebKeyParameterNames.PublicKeyUse),
            Algorithm = GetMember(published, JsonWebKeyParameterNames.Algorithm),
        };
        var expected = Assert.IsType<JsonObject>(JsonNode.Parse(published.GetRawText()));
        if (expected[JsonWebKeyParameterNames.X509CertificateChain] is JsonArray chain)
        {
            // The read keeps only the leaf certificate (RFC 7517 §4.7), and the export adds its SHA-256 thumbprint.
            var leaf = Assert.IsType<JsonValue>(chain[0], exactMatch: false).GetValue<string>();
            expected[JsonWebKeyParameterNames.X509CertificateChain] = new JsonArray(leaf);
            expected[JsonWebKeyParameterNames.X509CertificateSha256Thumbprint] =
                BinaryTextEncoding.EncodeToString(
                    SHA256.HashData(
                        BinaryTextEncoding.DecodeToArray(leaf, BinaryTextFormat.Base64)
                    ),
                    BinaryTextFormat.Base64UrlStrict
                );
        }

        var secretKey = descriptor.ImportPublicKey(metadata, projection.ReadPublicKey(published));
        var exported = projection.ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(exported.ToJsonString())));
    }

    #endregion

    #region ExportPublicKey Tests

    [Theory]
    [MemberData(nameof(GetPrivateKeys))]
    public void ExportPublicKey_WhenTheKeyIsPrivate_WritesThePublishedPublicKeyMembers(
        string example,
        int key
    )
    {
        var published = LoadKey(example, key);
        var projection = GetProjection(published);
        var secretKey = SpecificationExample.CreateKey(SecretKeyFactory, published);

        var exported = projection.ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.All(projection.JwkKeyType.ThumbprintMembers, name =>
            Assert.Equal(GetMember(published, name), exported.GetMember(name))
        );
    }

    [Theory]
    [MemberData(nameof(GetSymmetricKeys))]
    public void ExportPublicKey_WhenTheKeyIsSymmetric_ReturnsNull(string example, int key)
    {
        var published = LoadKey(example, key);
        var projection = GetProjection(published);
        var secretKey = SpecificationExample.CreateKey(SecretKeyFactory, published);

        var exported = projection.ExportPublicKey(secretKey);

        Assert.Null(exported);
    }

    #endregion

    #region ExportPrivateKey Tests

    [Theory]
    [MemberData(nameof(GetSymmetricKeys))]
    public void ExportPrivateKey_WhenTheKeyIsSymmetric_WritesThePublishedKey(
        string example,
        int key
    )
    {
        var published = LoadKey(example, key);
        var secretKey = Assert.IsAssignableFrom<SymmetricSecretKey>(
            SpecificationExample.CreateKey(SecretKeyFactory, published)
        );
        var exported = BufferFactory.CreateArrayBufferWriter();

        secretKey.ExportPrivateKey(ref exported);

        Assert.Equal(
            GetMember(published, JsonWebKeyParameterNames.SymmetricKey),
            BinaryTextEncoding.EncodeToString(
                exported.WrittenSpan,
                BinaryTextFormat.Base64UrlStrict
            )
        );
    }

    #endregion

    #region ComputeThumbprint Tests

    [Theory]
    [MemberData(nameof(GetThumbprints))]
    public void ComputeThumbprint_WhenTheExamplePublishesAThumbprint_ComputesItAgain(string example)
    {
        var specificationExample = SpecificationExample.Load(example);
        Assert.True(
            JsonWebKeyProjectionCatalog.TryCreateJsonWebKey(
                specificationExample.Keys[0],
                out var jsonWebKey,
                out _
            )
        );

        var thumbprint = jsonWebKey.ComputeThumbprint();

        Assert.Equal(specificationExample.Thumbprint, thumbprint);
    }

    #endregion

    #region Parse Tests

    [Theory]
    [MemberData(nameof(GetPublicKeySets))]
    public void Parse_WhenTheExampleKeysArePublic_WritesTheSetBack(string example)
    {
        var specificationExample = SpecificationExample.Load(example);
        var published = new JsonObject
        {
            [JsonWebKeySetParameterNames.Keys] = JsonNode.Parse(
                specificationExample.Root.GetProperty(JsonWebKeySetParameterNames.Keys).GetRawText()
            ),
        };

        var jsonWebKeySet = JsonWebKeySet.Parse(published.ToJsonString());

        Assert.True(JsonNode.DeepEquals(published, JsonNode.Parse(jsonWebKeySet.ToJsonString())));
    }

    #endregion

    #region Scaffolding

    /// <summary>
    /// Gets each key of the key examples that <paramref name="predicate"/> selects, by its data file and its index.
    /// </summary>
    private static TheoryData<string, int> GetKeys(Func<JsonElement, bool> predicate)
    {
        var data = new TheoryData<string, int>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (!example.IsKeyExample)
                continue;

            for (var key = 0; key < example.Keys.Count; key++)
            {
                if (predicate(example.Keys[key]))
                    data.Add(fileName, key);
            }
        }

        return data;
    }

    /// <summary>
    /// Determines whether a JWK is a symmetric key, one whose key type is <c>oct</c>.
    /// </summary>
    private static bool IsSymmetric(JsonElement jwk) =>
        GetMember(jwk, JsonWebKeyParameterNames.KeyType) == JsonWebKeyTypes.Oct;

    /// <summary>
    /// Determines whether a JWK carries the <c>d</c> member, which every private RSA or EC key has.
    /// </summary>
    private static bool IsPrivate(JsonElement jwk) =>
        jwk.TryGetProperty(JsonWebKeyParameterNames.D, out _);

    /// <summary>
    /// Gets the value of a JWK's string member, or <see langword="null"/> when it has none.
    /// </summary>
    private static string? GetMember(JsonElement jwk, string name) =>
        jwk.TryGetProperty(name, out var value) ? value.GetString() : null;

    /// <summary>
    /// Gets the JWK at the given index of an example's keys.
    /// </summary>
    private static JsonElement LoadKey(string example, int key) =>
        SpecificationExample.Load(example).Keys[key];

    /// <summary>
    /// Gets the JSON Web Key projection of a JWK's key type.
    /// </summary>
    private IJsonWebKeyProjection GetProjection(JsonElement jwk)
    {
        var keyType = GetMember(jwk, JsonWebKeyParameterNames.KeyType);
        Assert.NotNull(keyType);
        Assert.True(JsonWebKeyProjectionCatalog.TryGetByJwkKeyType(keyType, out var projection));
        return projection;
    }

    #endregion
}
