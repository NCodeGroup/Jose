// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Exceptions;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.Collections;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.KeyTypes;

namespace NCode.Jose.Site.Guides;

public class SignAndVerifyAJwsSamples
{
    private const string Payload = """{"sub":"alice"}""";

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    private static SignatureAlgorithm GetSignatureAlgorithm(
        ServiceProvider provider,
        string code
    )
    {
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm(code, out var algorithm))
            Assert.Fail($"{code} is not registered.");
        return algorithm;
    }

    private static SymmetricSecretKey CreateHmacKey(ServiceProvider provider)
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        return provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
    }

    [Fact]
    public async Task SiteJwsServicesSample_Runs()
    {
        // begin-snippet: SiteJwsServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = services.BuildServiceProvider();

        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        // end-snippet

        var hasHs256 = algorithms.TryGetSignatureAlgorithm("HS256", out _);
        Assert.True(hasHs256);
    }

    [Fact]
    public async Task SiteJwsSignHmacSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwsSignHmac
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-1" },
            keyBytes
        );
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            throw new InvalidOperationException("HS256 is not registered.");

        var encoder = serializer.CreateEncoder(
            new JoseSigningOptions(new JoseSigningCredentials(key, hs256))
        );
        var token = await encoder.EncodeAsync("""{"sub":"alice"}""", cancellationToken);
        // end-snippet

        // begin-snippet: SiteJwsVerify
        var payload = await serializer.DecodeAsync(token, key, cancellationToken);
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(Payload, payload);
        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteJwsSignEcdsaSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var es256 = GetSignatureAlgorithm(provider, "ES256");
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwsSignEcdsa
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );

        var encoder = serializer.CreateEncoder(
            new JoseSigningOptions(new JoseSigningCredentials(signingKey, es256))
        );
        var token = await encoder.EncodeAsync("""{"sub":"alice"}""", cancellationToken);

        var payload = await serializer.DecodeAsync(
            token,
            verificationKey,
            cancellationToken
        );
        // end-snippet

        Assert.Equal(Payload, payload);
    }

    [Fact]
    public async Task SiteJwsSignMlDsaSample_Runs()
    {
        // The site's sample needs a platform that supports ML-DSA; elsewhere there's nothing to show.
        if (!MLDsa.IsSupported)
            return;

        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var keyTypes = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwsSignMlDsa
        if (!algorithms.TryGetSignatureAlgorithm("ML-DSA-65", out var mlDsa65))
            throw new PlatformNotSupportedException("This platform has no ML-DSA.");
        if (!keyTypes.TryGet(SecretKeyTypes.Akp, out var akp))
            throw new InvalidOperationException("The AKP key type is not registered.");

        using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(
            isSensitive: true
        );
        IBufferWriter<byte> writer = keyMaterial;
        using var generated = akp.GenerateKeyMaterial(
            new SecretKeyGenerationParameters
            {
                Curve = "ML-DSA-65",
                KeySizeBits = MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes * 8,
            },
            ref writer
        );
        var signingKey = akp.DeserializeKeyMaterial(
            new KeyMetadata { KeyId = "ml-dsa-1" },
            generated.SecretEncoding,
            keyMaterial.WrittenSpan
        );

        var encoder = serializer.CreateEncoder(
            new JoseSigningOptions(new JoseSigningCredentials(signingKey, mlDsa65))
        );
        var token = await encoder.EncodeAsync("""{"sub":"alice"}""", cancellationToken);

        var payload = await serializer.DecodeAsync(token, signingKey, cancellationToken);
        // end-snippet

        Assert.IsType<AkpSecretKey>(signingKey, exactMatch: false);
        Assert.Equal(Payload, payload);
    }

    [Fact]
    public async Task SiteJwsReadHeaderSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var collectionFactory =
            provider.GetRequiredService<ISecretKeyCollectionFactory>();
        var hs256 = GetSignatureAlgorithm(provider, "HS256");
        var cancellationToken = CancellationToken.None;
        var key = CreateHmacKey(provider);
        var otherBytes = RandomNumberGenerator.GetBytes(32);
        var other = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-2" },
            otherBytes
        );
        var keys = collectionFactory.Create([other, key]);
        var token = await serializer
            .CreateEncoder(new JoseSigningOptions(new JoseSigningCredentials(key, hs256)))
            .EncodeAsync(Payload, cancellationToken);

        // begin-snippet: SiteJwsReadHeader
        var parsed = serializer.Parse(token);
        var keyId = parsed.Header.GetProperty("kid").GetString();
        if (keyId is null || !keys.TryGetByKeyId(keyId, out var verificationKey))
            throw new InvalidOperationException("The token names no key we hold.");

        var payload = await serializer.DecodeAsync(
            parsed,
            verificationKey,
            cancellationToken
        );
        // end-snippet

        Assert.Equal("hmac-1", keyId);
        Assert.Equal(Payload, payload);
    }

    [Fact]
    public async Task SiteJwsDetachedSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var hs256 = GetSignatureAlgorithm(provider, "HS256");
        var key = CreateHmacKey(provider);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwsDetached
        var document = """{"invoice":42,"total":"19.99"}""";
        var encoder = serializer.CreateEncoder(
            new JoseSigningOptions(new JoseSigningCredentials(key, hs256))
            {
                DetachPayload = true,
            }
        );
        var signature = await encoder.EncodeAsync(document, cancellationToken);

        serializer.VerifyJws(signature, key, document);
        // end-snippet

        Assert.Contains("..", signature, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheKeyDiffers_ThrowsJoseIntegrityException()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var hs256 = GetSignatureAlgorithm(provider, "HS256");
        var key = CreateHmacKey(provider);
        var wrongKey = CreateHmacKey(provider);
        var token = await serializer
            .CreateEncoder(new JoseSigningOptions(new JoseSigningCredentials(key, hs256)))
            .EncodeAsync(Payload, CancellationToken.None);

        await Assert.ThrowsAsync<JoseIntegrityException>(async () =>
            await serializer.DecodeAsync(token, wrongKey, CancellationToken.None)
        );
    }
}
