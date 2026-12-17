// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.SpecificationExamples;

/// <summary>
/// Proves JWS against the examples RFC 7515, RFC 7519 and RFC 7520 publish: each serialization verifies as published
/// with each of its example's keys, an altered payload fails, and where the algorithm is deterministic, HMAC or
/// RSASSA-PKCS1-v1_5, signing each published JWS Signing Input produces the published signature again.
/// </summary>
public sealed class JwsSpecificationExampleTests : IAsyncLifetime
{
    private static string[] DeterministicAlgorithms { get; } =
    [
        AlgorithmNames.DigitalSignature.HmacSha256,
        AlgorithmNames.DigitalSignature.HmacSha384,
        AlgorithmNames.DigitalSignature.HmacSha512,
        AlgorithmNames.DigitalSignature.RsaSha256,
        AlgorithmNames.DigitalSignature.RsaSha384,
        AlgorithmNames.DigitalSignature.RsaSha512,
    ];

    private ServiceProvider ServiceProvider { get; }

    public JwsSpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    private IJoseSerializer JoseSerializer => ServiceProvider.GetRequiredService<IJoseSerializer>();

    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    private IAlgorithmCollection Algorithms =>
        ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    /// <summary>
    /// Gets each serialization of the JWS examples, those that aren't <see cref="SpecificationExample.IsEncrypted"/>,
    /// whose <see cref="SpecificationExample.IsDetached"/> equals <paramref name="detached"/>, by its data file and its
    /// form, with each of the example's keys by its index.
    /// </summary>
    public static TheoryData<string, string, int> GetSerializations(bool detached)
    {
        var data = new TheoryData<string, string, int>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (example.IsEncrypted || example.IsDetached != detached)
                continue;

            var keyCount = example.Keys.Count;
            foreach (
                var form in SpecificationExample.Forms.Where(form =>
                    example.GetSerialization(form) is not null
                )
            )
            {
                for (var key = 0; key < keyCount; key++)
                    data.Add(fileName, form, key);
            }
        }

        return data;
    }

    /// <summary>
    /// Gets each signature of the JWS examples whose algorithm is deterministic, by its example's data file, its
    /// serialization's form and its index in that serialization.
    /// </summary>
    public static TheoryData<string, string, int> GetDeterministicSignatures()
    {
        var data = new TheoryData<string, string, int>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var example = SpecificationExample.Load(fileName);
            if (example.IsEncrypted)
                continue;

            foreach (var form in SpecificationExample.Forms)
            {
                if (example.GetSerialization(form) is not { } token)
                    continue;

                var signatures = GetSignatures(token, form);
                for (var index = 0; index < signatures.Count; index++)
                {
                    if (DeterministicAlgorithms.Contains(signatures[index].Algorithm))
                        data.Add(fileName, form, index);
                }
            }
        }

        return data;
    }

    #region DecodeAsync Tests

    [Theory]
    [MemberData(nameof(GetSerializations), false)]
    public async Task DecodeAsync_WhenTheSerializationIsPublished_WritesThePublishedPayload(
        string example,
        string form,
        int key
    )
    {
        var (specificationExample, token, secretKey) = Load(example, form, key);
        var payload = BufferFactory.CreateArrayBufferWriter<byte>();

        await JoseSerializer.DecodeAsync(
            JoseSerializer.Parse(token),
            secretKey,
            payload,
            CancellationToken.None
        );

        Assert.Equal(specificationExample.Payload, payload.WrittenSpan.ToArray());
    }

    [Theory]
    [MemberData(nameof(GetSerializations), false)]
    public async Task DecodeAsync_WhenThePublishedPayloadIsAltered_ThrowsJoseIntegrityException(
        string example,
        string form,
        int key
    )
    {
        var (specificationExample, token, secretKey) = Load(example, form, key);
        var alteredToken = ReplacePayload(token, form, [.. specificationExample.Payload, 0x21]);

        await Assert.ThrowsAsync<JoseIntegrityException>(async () =>
            await JoseSerializer.DecodeAsync(alteredToken, secretKey, CancellationToken.None)
        );
    }

    #endregion

    #region VerifyJws Tests

    [Theory]
    [MemberData(nameof(GetSerializations), true)]
    public void VerifyJws_WhenThePayloadIsDetached_VerifiesThePublishedSignature(
        string example,
        string form,
        int key
    )
    {
        var (specificationExample, token, secretKey) = Load(example, form, key);

        JoseSerializer.VerifyJws(token, secretKey, specificationExample.Payload.AsSpan());
    }

    #endregion

    #region SignAsync Tests

    [Theory]
    [MemberData(nameof(GetDeterministicSignatures))]
    public async Task SignAsync_WhenTheAlgorithmIsDeterministic_ProducesThePublishedSignature(
        string example,
        string form,
        int signature
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var token = specificationExample.GetSerialization(form);
        Assert.NotNull(token);
        var published = GetSignatures(token, form)[signature];
        Assert.True(Algorithms.TryGetSignatureAlgorithm(published.Algorithm, out var algorithm));
        var secretKey = specificationExample
            .Keys.Select(jwk => SpecificationExample.CreateKey(SecretKeyFactory, jwk))
            .First(algorithm.IsKeyCompatible);
        var encodedPayload = BinaryTextEncoding.EncodeToString(
            specificationExample.Payload,
            BinaryTextFormat.Base64UrlStrict
        );
        var signingInput = SecureEncoding.ASCII.GetBytes(
            $"{published.EncodedProtectedHeader}.{encodedPayload}"
        );
        var signatureBytes = new byte[algorithm.GetSignatureSizeBytes(secretKey.KeySizeBits)];

        var bytesWritten = await algorithm.SignAsync(
            secretKey,
            signingInput,
            signatureBytes,
            CancellationToken.None
        );

        Assert.Equal(
            published.EncodedSignature,
            BinaryTextEncoding.EncodeToString(
                signatureBytes.AsSpan(0, bytesWritten),
                BinaryTextFormat.Base64UrlStrict
            )
        );
    }

    #endregion

    #region Scaffolding

    /// <summary>
    /// Loads an example, its serialization in the given form and the secret key of its JWK at the given index.
    /// </summary>
    private (SpecificationExample Example, string Token, SecretKey Key) Load(
        string example,
        string form,
        int key
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        var token = specificationExample.GetSerialization(form);
        Assert.NotNull(token);
        var secretKey = SpecificationExample.CreateKey(
            SecretKeyFactory,
            specificationExample.Keys[key]
        );
        return (specificationExample, token, secretKey);
    }

    /// <summary>
    /// Gets each signature of a serialization: its encoded protected header, empty when it has none, the algorithm its
    /// protected or unprotected header names, and its encoded signature.
    /// </summary>
    private static List<(
        string EncodedProtectedHeader,
        string Algorithm,
        string EncodedSignature
    )> GetSignatures(string token, string form)
    {
        if (form == "compact")
        {
            var segments = token.Split('.');
            return [(segments[0], ReadAlgorithm(segments[0], default), segments[2])];
        }

        var root = JsonElement.Parse(token);
        JsonElement[] signatures =
            form == "general"
                ? [.. root.GetProperty(JoseClaimNames.Json.Signatures).EnumerateArray()]
                : [root];
        return
        [
            .. signatures.Select(signature =>
            {
                var encodedProtectedHeader = signature.TryGetProperty(
                    JoseClaimNames.Json.Protected,
                    out var protectedHeader
                )
                    ? protectedHeader.GetString() ?? ""
                    : "";
                var header = signature.TryGetProperty(
                    JoseClaimNames.Json.Header,
                    out var unprotectedHeader
                )
                    ? unprotectedHeader
                    : default;
                return (
                    encodedProtectedHeader,
                    ReadAlgorithm(encodedProtectedHeader, header),
                    signature.GetProperty(JoseClaimNames.Json.Signature).GetString() ?? ""
                );
            }),
        ];
    }

    /// <summary>
    /// Reads the <c>alg</c> of a signature's protected header, or of its unprotected header when the protected one has
    /// none.
    /// </summary>
    private static string ReadAlgorithm(string encodedProtectedHeader, JsonElement header)
    {
        if (encodedProtectedHeader.Length > 0)
        {
            var protectedHeader = JsonElement.Parse(
                BinaryTextEncoding.DecodeToArray(
                    encodedProtectedHeader,
                    BinaryTextFormat.Base64UrlStrict
                )
            );
            if (protectedHeader.TryGetProperty(JoseClaimNames.Header.Alg, out var algorithm))
                return algorithm.GetString() ?? "";
        }

        return header.GetProperty(JoseClaimNames.Header.Alg).GetString() ?? "";
    }

    /// <summary>
    /// Replaces a serialization's payload with the given one, keeping the published signatures, which sign the original
    /// payload and so don't match the new one.
    /// </summary>
    private static string ReplacePayload(string token, string form, byte[] payload)
    {
        var encodedPayload = BinaryTextEncoding.EncodeToString(
            payload,
            BinaryTextFormat.Base64UrlStrict
        );
        if (form == "compact")
        {
            var segments = token.Split('.');
            return $"{segments[0]}.{encodedPayload}.{segments[2]}";
        }

        var root = Assert.IsType<JsonObject>(JsonNode.Parse(token));
        root[JoseClaimNames.Json.Payload] = encodedPayload;
        return root.ToJsonString();
    }

    #endregion
}
