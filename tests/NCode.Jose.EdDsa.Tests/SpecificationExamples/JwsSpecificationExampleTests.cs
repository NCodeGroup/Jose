// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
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
/// Proves <c>EdDSA</c> JWS against the examples RFC 8037 publishes: each compact serialization verifies as published
/// with each of its example's keys, an altered payload fails, and since Ed25519 is deterministic, signing the published
/// JWS Signing Input with each private key produces the published signature again.
/// </summary>
public sealed class JwsSpecificationExampleTests : IAsyncLifetime
{
    /// <summary>
    /// The name <see cref="SpecificationExample.Forms"/> gives the JWS Compact Serialization, the one form RFC 8037
    /// gives its examples in.
    /// </summary>
    private const string CompactForm = "compact";

    /// <summary>
    /// Gets each compact serialization of the JWS examples by its data file, with each of the example's keys by its
    /// index.
    /// </summary>
    public static TheoryData<string, int> GetSerializations() => GetKeys(_ => true);

    /// <summary>
    /// Gets each compact serialization of the JWS examples by its data file, with each of the example's private keys,
    /// those with a <c>d</c> member, by its index.
    /// </summary>
    public static TheoryData<string, int> GetSigningKeys() =>
        GetKeys(jwk => jwk.TryGetProperty(JsonWebKeyParameterNames.D, out _));

    /// <summary>
    /// Gets each compact serialization of the JWS examples by its data file, with each of the example's keys that
    /// <paramref name="predicate"/> selects by its index, reading each data file once.
    /// </summary>
    private static TheoryData<string, int> GetKeys(Func<JsonElement, bool> predicate)
    {
        var data = new TheoryData<string, int>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (example.GetSerialization(CompactForm) is null)
                continue;

            var keys = example.Keys;
            for (var key = 0; key < keys.Count; key++)
            {
                if (predicate(keys[key]))
                    data.Add(fileName, key);
            }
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
    public JwsSpecificationExampleTests()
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
    /// Gets the JOSE serializer that verifies the serializations.
    /// </summary>
    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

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

    #region DecodeAsync Tests

    [Theory]
    [MemberData(nameof(GetSerializations))]
    public async Task DecodeAsync_WhenTheSerializationIsPublished_WritesThePublishedPayload(
        string example,
        int key
    )
    {
        var (specificationExample, segments, secretKey) = Load(example, key);
        var payload = BufferFactory.CreateArrayBufferWriter<byte>();

        await JoseSerializer.DecodeAsync(
            JoseSerializer.Parse(string.Join('.', segments)),
            secretKey,
            payload,
            CancellationToken.None
        );

        Assert.Equal(specificationExample.Payload, payload.WrittenSpan.ToArray());
    }

    [Theory]
    [MemberData(nameof(GetSerializations))]
    public async Task DecodeAsync_WhenThePublishedPayloadIsAltered_ThrowsJoseIntegrityException(
        string example,
        int key
    )
    {
        var (specificationExample, segments, secretKey) = Load(example, key);
        var alteredPayload = BinaryTextEncoding.EncodeToString(
            [.. specificationExample.Payload, 0x21],
            BinaryTextFormat.Base64UrlStrict
        );
        var alteredToken = $"{segments[0]}.{alteredPayload}.{segments[2]}";

        await Assert.ThrowsAsync<JoseIntegrityException>(async () =>
            await JoseSerializer.DecodeAsync(alteredToken, secretKey, CancellationToken.None)
        );
    }

    #endregion

    #region SignAsync Tests

    [Theory]
    [MemberData(nameof(GetSigningKeys))]
    public async Task SignAsync_WhenTheKeyIsPrivate_ProducesThePublishedSignature(
        string example,
        int key
    )
    {
        var (_, segments, secretKey) = Load(example, key);
        var header = JsonElement.Parse(
            BinaryTextEncoding.DecodeToArray(segments[0], BinaryTextFormat.Base64UrlStrict)
        );
        var algorithmName = header.GetProperty(JoseClaimNames.Header.Alg).GetString() ?? "";
        Assert.True(Algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm));
        var signingInput = SecureEncoding.ASCII.GetBytes($"{segments[0]}.{segments[1]}");
        var signature = new byte[algorithm.GetSignatureSizeBytes(secretKey.KeySizeBits)];

        var bytesWritten = await algorithm.SignAsync(
            secretKey,
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(
            segments[2],
            BinaryTextEncoding.EncodeToString(
                signature.AsSpan(0, bytesWritten),
                BinaryTextFormat.Base64UrlStrict
            )
        );
    }

    #endregion

    #region Scaffolding

    /// <summary>
    /// Loads an example, the three segments of its compact serialization and the secret key of its JWK at the given
    /// index.
    /// </summary>
    private (SpecificationExample Example, string[] Segments, SecretKey Key) Load(
        string example,
        int key
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var token = specificationExample.GetSerialization(CompactForm);
        Assert.NotNull(token);
        var secretKey = SpecificationExample.CreateKey(
            Descriptor,
            Projection,
            specificationExample.Keys[key]
        );
        return (specificationExample, token.Split('.'), secretKey);
    }

    #endregion
}
