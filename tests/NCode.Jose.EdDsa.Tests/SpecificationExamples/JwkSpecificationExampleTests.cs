// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>OKP</c> JWKs against the key examples RFC 8037 publishes: each public key parses as a JSON Web Key and,
/// with the other keys of its example, as a JWK Set, that write its published members back, and imported into the key
/// model, it exports them again; each private key is refused as a JSON Web Key, and created in the key model from its
/// <c>d</c>, exports its published public key members; and the published thumbprint is computed again.
/// </summary>
public sealed class JwkSpecificationExampleTests : IAsyncLifetime
{
    /// <summary>
    /// Gets each public key of the key examples, one without a <c>d</c> member, by its data file and its index.
    /// </summary>
    public static TheoryData<string, int> GetPublicKeys() => GetKeys(jwk => !IsPrivate(jwk));

    /// <summary>
    /// Gets each private key of the key examples, one with a <c>d</c> member, by its data file and its index.
    /// </summary>
    public static TheoryData<string, int> GetPrivateKeys() => GetKeys(IsPrivate);

    /// <summary>
    /// Gets the data file of each key example whose keys are all public.
    /// </summary>
    public static TheoryData<string> GetPublicKeySets()
    {
        var data = new TheoryData<string>();
        foreach (var example in EnumerateKeyExamples())
        {
            if (example.Keys.All(jwk => !IsPrivate(jwk)))
                data.Add(example.FileName);
        }

        return data;
    }

    /// <summary>
    /// Gets the data file of each key example that publishes a thumbprint.
    /// </summary>
    public static TheoryData<string> GetThumbprints()
    {
        var data = new TheoryData<string>();
        foreach (var example in EnumerateKeyExamples())
        {
            if (example.Thumbprint is not null)
                data.Add(example.FileName);
        }

        return data;
    }

    /// <summary>
    /// Lists the key examples, those that give no serialization, reading each data file once.
    /// </summary>
    private static IEnumerable<SpecificationExample> EnumerateKeyExamples()
    {
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (example.IsKeyExample)
                yield return example;
        }
    }

    /// <summary>
    /// Gets each key of the key examples that <paramref name="predicate"/> selects, by its data file and its index.
    /// </summary>
    private static TheoryData<string, int> GetKeys(Func<JsonElement, bool> predicate)
    {
        var data = new TheoryData<string, int>();
        foreach (var example in EnumerateKeyExamples())
        {
            var keys = example.Keys;
            for (var key = 0; key < keys.Count; key++)
            {
                if (predicate(keys[key]))
                    data.Add(example.FileName, key);
            }
        }

        return data;
    }

    /// <summary>
    /// Determines whether a JWK carries the <c>d</c> member, which every private <c>OKP</c> key has.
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
    /// Gets the services the tests resolve the JOSE library and the key model from.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Gets the catalog of the JSON Web Key projections the JOSE library and the <c>OKP</c> key type register.
    /// </summary>
    private IJsonWebKeyProjectionCatalog JsonWebKeyProjectionCatalog { get; }

    /// <summary>
    /// Gets the key type descriptor of <c>OKP</c> keys.
    /// </summary>
    private ISecretKeyTypeDescriptor Descriptor { get; }

    /// <summary>
    /// Gets the JSON Web Key projection of <c>OKP</c> keys.
    /// </summary>
    private IJsonWebKeyProjection Projection { get; }

    /// <summary>
    /// Initializes the services with the key model, the JOSE library and the <c>OKP</c> key type, and resolves the
    /// projection catalog and the <c>OKP</c> key type's descriptor and projection.
    /// </summary>
    public JwkSpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        JsonWebKeyProjectionCatalog =
            ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(keyTypeCatalog.TryGet(OkpSecretKey.TypeName, out var descriptor));
        Descriptor = descriptor;
        Assert.True(JsonWebKeyProjectionCatalog.TryGet(OkpSecretKey.TypeName, out var projection));
        Projection = projection;
    }

    /// <summary>
    /// Completes at once: the services are built in the constructor.
    /// </summary>
    public Task InitializeAsync() => Task.CompletedTask;

    /// <summary>
    /// Disposes the services.
    /// </summary>
    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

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
    [MemberData(nameof(GetPrivateKeys))]
    public void TryCreateJsonWebKey_WhenTheKeyIsPrivate_ThrowsArgumentException(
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
        var metadata = new KeyMetadata
        {
            KeyId = GetMember(published, JsonWebKeyParameterNames.KeyId),
        };

        var secretKey = Descriptor.ImportPublicKey(metadata, Projection.ReadPublicKey(published));
        var exported = Projection.ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.True(
            JsonNode.DeepEquals(
                JsonNode.Parse(published.GetRawText()),
                JsonNode.Parse(exported.ToJsonString())
            )
        );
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
        var secretKey = SpecificationExample.CreateKey(Descriptor, Projection, published);

        var exported = Projection.ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.All(Projection.JwkKeyType.ThumbprintMembers, name =>
            Assert.Equal(GetMember(published, name), exported.GetMember(name))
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
}
