// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using Xunit;
using Base64UrlEncoder = Microsoft.IdentityModel.Tokens.Base64UrlEncoder;
using IdentityModelJsonWebKey = Microsoft.IdentityModel.Tokens.JsonWebKey;
using IdentityModelJsonWebKeyConverter = Microsoft.IdentityModel.Tokens.JsonWebKeyConverter;
using IdentityModelJsonWebKeySet = Microsoft.IdentityModel.Tokens.JsonWebKeySet;

namespace NCode.Jose.Interop.Tests;

/// <summary>
/// Proves that a JWK Set NCode.Jwk writes reads in Microsoft.IdentityModel, and one Microsoft.IdentityModel writes
/// reads in NCode.Jwk, with each key's <c>kid</c> and RFC 7638 thumbprint.
/// </summary>
public sealed class JsonWebKeySetInteropTests : IAsyncLifetime
{
    /// <summary>
    /// The <c>kid</c> of the RSA key in each JWK Set.
    /// </summary>
    private const string RsaKeyId = "rsa-1";

    /// <summary>
    /// The <c>kid</c> of the P-256 key in each JWK Set.
    /// </summary>
    private const string EcKeyId = "ec-1";

    /// <summary>
    /// Gets the options that write a Microsoft.IdentityModel JWK Set without its null members and empty lists.
    /// </summary>
    private static JsonSerializerOptions WithoutEmptyMembers { get; } =
        new()
        {
            TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { OmitEmptyMembers } },
        };

    /// <summary>
    /// Gets the services of NCode.Secrets and NCode.Jose.
    /// </summary>
    private ServiceProvider Services { get; } = CreateServices();

    /// <summary>
    /// Gets the factory of NCode.Secrets keys.
    /// </summary>
    private ISecretKeyFactory KeyFactory => Services.GetRequiredService<ISecretKeyFactory>();

    /// <summary>
    /// Gets the catalog of the JSON Web Key forms of the key types.
    /// </summary>
    private IJsonWebKeyProjectionCatalog ProjectionCatalog =>
        Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await Services.DisposeAsync();

    /// <summary>
    /// Builds the services of NCode.Secrets and NCode.Jose.
    /// </summary>
    /// <returns>The service provider, which the test class disposes.</returns>
    private static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Leaves a property out of the JSON when its value is null or an empty list.
    /// </summary>
    /// <param name="typeInfo">The contract of a type the serializer writes.</param>
    private static void OmitEmptyMembers(JsonTypeInfo typeInfo)
    {
        foreach (var property in typeInfo.Properties)
        {
            property.ShouldSerialize = static (_, value) =>
                value is not null and not ICollection { Count: 0 };
        }
    }

    /// <summary>
    /// Exports the public JSON Web Key of a key pair as NCode.Jose does, from its NCode.Secrets private key.
    /// </summary>
    /// <param name="pair">The key pair.</param>
    /// <param name="keyId">The key's <c>kid</c>.</param>
    /// <returns>The public JSON Web Key.</returns>
    private JsonWebKey Export(AsymmetricAlgorithm pair, string keyId)
    {
        var secretKey = InteropKeys.ToSecretKey(KeyFactory, pair, keyId);
        Assert.True(ProjectionCatalog.TryGet(secretKey.KeyType, out var projection));
        var publicKey = projection.ExportPublicKey(secretKey);
        Assert.NotNull(publicKey);
        return publicKey;
    }

    /// <summary>
    /// Builds the Microsoft.IdentityModel JWK Set of the public keys of an RSA and a P-256 key pair.
    /// </summary>
    /// <param name="rsa">The RSA key pair, whose <c>kid</c> is <see cref="RsaKeyId"/>.</param>
    /// <param name="ecdsa">The P-256 key pair, whose <c>kid</c> is <see cref="EcKeyId"/>.</param>
    /// <returns>The JWK Set.</returns>
    private static IdentityModelJsonWebKeySet CreateIdentityModelSet(
        AsymmetricAlgorithm rsa,
        AsymmetricAlgorithm ecdsa
    )
    {
        using var rsaPublicKey = InteropKeys.CreatePublic(rsa);
        using var ecdsaPublicKey = InteropKeys.CreatePublic(ecdsa);
        var set = new IdentityModelJsonWebKeySet();
        set.Keys.Add(
            IdentityModelJsonWebKeyConverter.ConvertFromSecurityKey(
                InteropKeys.ToSecurityKey(rsaPublicKey, RsaKeyId)
            )
        );
        set.Keys.Add(
            IdentityModelJsonWebKeyConverter.ConvertFromSecurityKey(
                InteropKeys.ToSecurityKey(ecdsaPublicKey, EcKeyId)
            )
        );
        return set;
    }

    /// <summary>
    /// Gets the <c>kid</c> and the base64url of the RFC 7638 SHA-256 thumbprint of a Microsoft.IdentityModel key.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <returns>The <c>kid</c> and the thumbprint.</returns>
    private static (string?, string) Describe(IdentityModelJsonWebKey key) =>
        (key.Kid, Base64UrlEncoder.Encode(key.ComputeJwkThumbprint()));

    /// <summary>
    /// Gets the <c>kid</c> and the RFC 7638 SHA-256 thumbprint of an NCode.Jwk key.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <returns>The <c>kid</c> and the thumbprint.</returns>
    private static (string?, string) Describe(JsonWebKey key) =>
        (key.KeyId, key.ComputeThumbprint());

    #region ToJsonString Tests

    [Fact]
    public void ToJsonString_WhenIdentityModelReadsTheSet_KeepsEachKeyIdAndThumbprint()
    {
        using var rsa = InteropKeys.Create(InteropKeys.RsaKind);
        using var ecdsa = InteropKeys.Create(InteropKeys.P256Kind);
        JsonWebKey[] keys = [Export(rsa, RsaKeyId), Export(ecdsa, EcKeyId)];
        var json = new JsonWebKeySet(keys).ToJsonString();

        var read = new IdentityModelJsonWebKeySet(json);

        Assert.Equal(keys.Select(Describe), read.Keys.Select(Describe));
    }

    #endregion

    #region Parse Tests

    [Fact]
    public void Parse_WhenIdentityModelWroteTheSetWithoutEmptyMembers_KeepsEachKeyIdAndThumbprint()
    {
        using var rsa = InteropKeys.Create(InteropKeys.RsaKind);
        using var ecdsa = InteropKeys.Create(InteropKeys.P256Kind);
        var set = CreateIdentityModelSet(rsa, ecdsa);
        var json = JsonSerializer.Serialize(set, WithoutEmptyMembers);

        var read = JsonWebKeySet.Parse(json);

        Assert.Equal(set.Keys.Select(Describe), read.Keys.Select(Describe));
    }

    [Fact]
    public void Parse_WhenSystemTextJsonWroteTheSetWithItsDefaults_KeepsEachKeyIdAndThumbprint()
    {
        using var rsa = InteropKeys.Create(InteropKeys.RsaKind);
        using var ecdsa = InteropKeys.Create(InteropKeys.P256Kind);
        var set = CreateIdentityModelSet(rsa, ecdsa);
        var json = JsonSerializer.Serialize(set);
        Assert.Contains("\"oth\":[]", json, StringComparison.Ordinal);

        var read = JsonWebKeySet.Parse(json);

        Assert.Equal(set.Keys.Select(Describe), read.Keys.Select(Describe));
    }

    [Fact]
    public void Deserialize_WhenSystemTextJsonWroteTheSetWithItsDefaults_KeepsEachKeyIdAndThumbprint()
    {
        using var rsa = InteropKeys.Create(InteropKeys.RsaKind);
        using var ecdsa = InteropKeys.Create(InteropKeys.P256Kind);
        var set = CreateIdentityModelSet(rsa, ecdsa);
        var json = JsonSerializer.Serialize(set);

        var read = JsonSerializer.Deserialize<JsonWebKeySet>(json);

        Assert.NotNull(read);
        Assert.Equal(set.Keys.Select(Describe), read.Keys.Select(Describe));
    }

    #endregion
}
