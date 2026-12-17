// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.SpecificationExamples;

/// <summary>
/// Proves the <c>ECDH-ES</c> key agreement over X25519 and X448 against the examples RFC 8037 publishes: the published
/// ephemeral secret has the published ephemeral public key, the sender's agreement of that secret with the
/// recipient's published public key and the recipient's agreement of its private key with the published ephemeral
/// public key both produce the published shared secret, and the algorithm the published header names accepts the
/// recipient's key. The examples publish no ciphertext, and the sender's half of the agreement draws its ephemeral key
/// itself, so no test encrypts a JWE.
/// </summary>
public sealed class EcdhSpecificationExampleTests : IAsyncLifetime
{
    /// <summary>
    /// Gets the data file of each key agreement example.
    /// </summary>
    public static TheoryData<string> GetKeyAgreements()
    {
        var data = new TheoryData<string>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (example.IsKeyAgreement)
                data.Add(fileName);
        }

        return data;
    }

    /// <summary>
    /// Gets the services the tests resolve the JOSE library and the key model from.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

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
    /// <c>OKP</c> key type's descriptor and projection.
    /// </summary>
    public EcdhSpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        var keyTypeCatalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(keyTypeCatalog.TryGet(OkpSecretKey.TypeName, out var descriptor));
        Descriptor = descriptor;
        var projectionCatalog = ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(projectionCatalog.TryGet(OkpSecretKey.TypeName, out var projection));
        Projection = projection;
    }

    /// <summary>
    /// Gets the algorithms the JOSE library and the <c>OKP</c> key type register.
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

    #region ExportPublicKey Tests

    [Theory]
    [MemberData(nameof(GetKeyAgreements))]
    public void ExportPublicKey_WhenTheKeyIsTheEphemeralSecret_WritesThePublishedEpk(string example)
    {
        var specificationExample = SpecificationExample.Load(example);
        var epk = specificationExample.Header.GetProperty(JoseClaimNames.Header.Epk);
        var ephemeralKey = CreateEphemeralKey(specificationExample);

        var exported = Projection.ExportPublicKey(ephemeralKey);

        Assert.NotNull(exported);
        Assert.True(JsonElement.DeepEquals(epk, JsonElement.Parse(exported.ToJsonString())));
    }

    #endregion

    #region Agree Tests

    [Theory]
    [MemberData(nameof(GetKeyAgreements))]
    public void Agree_WhenTheSenderAgreesWithTheRecipientsPublicKey_ProducesThePublishedSharedSecret(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var ephemeralKey = CreateEphemeralKey(specificationExample);
        var recipientPublicKey = ImportPublicKey(specificationExample.Keys[0]);
        var keyAgreement = GetKeyAgreement(ephemeralKey);
        var sharedSecret = new byte[keyAgreement.GetSharedSecretSizeBytes(ephemeralKey)];

        // X25519 and X448 are symmetric in their two keys (RFC 7748 §6), so the recipient's half of the agreement,
        // given the ephemeral secret as its private key and the recipient's public key as its peer, computes the
        // sender's Z.
        keyAgreement.Agree(ephemeralKey, recipientPublicKey, sharedSecret);

        Assert.Equal(specificationExample.SharedSecret, sharedSecret);
    }

    [Theory]
    [MemberData(nameof(GetKeyAgreements))]
    public void Agree_WhenTheRecipientAgreesWithThePublishedEpk_ProducesThePublishedSharedSecret(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var recipientKey = SpecificationExample.CreateKey(
            Descriptor,
            Projection,
            specificationExample.Keys[0]
        );
        var ephemeralPublicKey = ImportPublicKey(
            specificationExample.Header.GetProperty(JoseClaimNames.Header.Epk)
        );
        var keyAgreement = GetKeyAgreement(recipientKey);
        var sharedSecret = new byte[keyAgreement.GetSharedSecretSizeBytes(recipientKey)];

        keyAgreement.Agree(recipientKey, ephemeralPublicKey, sharedSecret);

        Assert.Equal(specificationExample.SharedSecret, sharedSecret);
    }

    #endregion

    #region IsKeyCompatible Tests

    [Theory]
    [MemberData(nameof(GetKeyAgreements))]
    public void IsKeyCompatible_WhenTheHeaderNamesTheAlgorithm_AcceptsTheRecipientsKey(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var recipientKey = SpecificationExample.CreateKey(
            Descriptor,
            Projection,
            specificationExample.Keys[0]
        );
        var algorithmName = specificationExample
            .Header.GetProperty(JoseClaimNames.Header.Alg)
            .GetString()
            ?? "";
        Assert.True(Algorithms.TryGetKeyManagementAlgorithm(algorithmName, out var algorithm));

        var compatible = algorithm.IsKeyCompatible(recipientKey);

        Assert.True(compatible);
    }

    #endregion

    #region Scaffolding

    /// <summary>
    /// Creates the sender's ephemeral private key from an example's published ephemeral secret, on the curve its
    /// header's <c>epk</c> names.
    /// </summary>
    private SecretKey CreateEphemeralKey(SpecificationExample example)
    {
        var epk = example.Header.GetProperty(JoseClaimNames.Header.Epk);
        var curveName = epk.GetProperty(JsonWebKeyParameterNames.Curve).GetString();
        return SpecificationExample.CreatePrivateKey(
            Descriptor,
            new KeyMetadata(),
            curveName,
            example.EphemeralSecret
        );
    }

    /// <summary>
    /// Imports the public members of an <c>OKP</c> JWK, leaving out its <c>d</c> when it has one.
    /// </summary>
    private SecretKey ImportPublicKey(JsonElement jwk)
    {
        var publicJwk = new Dictionary<string, JsonElement>();
        foreach (var member in jwk.EnumerateObject())
        {
            if (member.Name != JsonWebKeyParameterNames.D)
                publicJwk.Add(member.Name, member.Value);
        }

        var element = JsonSerializer.SerializeToElement(publicJwk);
        return Descriptor.ImportPublicKey(new KeyMetadata(), Projection.ReadPublicKey(element));
    }

    /// <summary>
    /// Gets the registered key agreement that accepts the key.
    /// </summary>
    private IEcdhKeyAgreement GetKeyAgreement(SecretKey secretKey) =>
        ServiceProvider
            .GetServices<IEcdhKeyAgreement>()
            .Single(keyAgreement => keyAgreement.AlgorithmKeyType.IsKeyCompatible(secretKey));

    #endregion
}
