// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.AwsKms;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jose.Site.Guides;

public class KeysSamples
{
    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task SiteKeysServicesSample_Runs()
    {
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        // begin-snippet: SiteKeysServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        await using var provider = services.BuildServiceProvider();

        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        // end-snippet
    }

    [Fact]
    public async Task SiteKeysCreateSample_Runs()
    {
        await using var provider = CreateProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();

        // begin-snippet: SiteKeysCreate
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var hmacKey = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-1" },
            keyBytes
        );

        using var rsa = RSA.Create(3072);
        var rsaKey = keyFactory.CreateRsa(new KeyMetadata { KeyId = "rsa-1" }, rsa);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ecKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var ecPublicKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );
        // end-snippet

        Assert.Equal(256, hmacKey.KeySizeBits);
        Assert.Equal(3072, rsaKey.KeySizeBits);
        Assert.Equal(384, ecKey.KeySizeBits);
        Assert.Equal(SecretKeyTypes.Ecc, ecPublicKey.KeyType);
    }

    [Fact]
    public async Task SiteKeysPemSample_Runs()
    {
        await using var provider = CreateProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var source = RSA.Create(2048);
        var pem = source.ExportPkcs8PrivateKeyPem();

        // begin-snippet: SiteKeysPem
        var rsaKey = keyFactory.CreateRsaPem(
            new KeyMetadata
            {
                KeyId = "rsa-2026-01",
                ExpiresWhen = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
            },
            pem
        );
        // end-snippet

        Assert.Equal(2048, rsaKey.KeySizeBits);
        Assert.Equal("rsa-2026-01", rsaKey.Metadata.KeyId);
    }

    [Fact]
    public async Task SiteKeysCollectionSample_Runs()
    {
        await using var provider = CreateProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var currentBytes = RandomNumberGenerator.GetBytes(32);
        var current = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-2" },
            currentBytes
        );
        var previousBytes = RandomNumberGenerator.GetBytes(32);
        var previous = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-1" },
            previousBytes
        );

        // begin-snippet: SiteKeysCollection
        var collectionFactory =
            provider.GetRequiredService<ISecretKeyCollectionFactory>();
        var keys = collectionFactory.Create([current, previous]);

        var found = keys.TryGetByKeyId("hmac-1", out var key);
        // end-snippet

        Assert.True(found);
        Assert.Same(previous, key);
    }

    [Fact]
    public async Task SiteKeysExportJwkSample_Runs()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);

        // begin-snippet: SiteKeysExportJwk
        var projections = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        if (!projections.TryExportPublicKey(ecKey, out var jwk))
            throw new InvalidOperationException(
                $"No public JSON Web Key for {ecKey.KeyType}."
            );

        var json = jwk.ToJsonString();
        var thumbprint = jwk.ComputeThumbprint();
        var jwks = projections.ExportPublicKeySet([ecKey]);
        // end-snippet

        Assert.Single(jwks.Keys);
        Assert.Contains("\"kty\":\"EC\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"d\":", json, StringComparison.Ordinal);
        Assert.NotNull(thumbprint);
    }

    [Fact]
    public void SiteKeysParseJwkSample_Runs()
    {
        // begin-snippet: SiteKeysParseJwk
        var jwks = JsonWebKeySet.Parse(
            """
            {
              "keys": [
                {
                  "kty": "EC",
                  "kid": "ec-1",
                  "crv": "P-256",
                  "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                  "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
                }
              ]
            }
            """
        );
        if (!jwks.TryGetKey("ec-1", out var jwk))
            throw new InvalidOperationException("The set has no key ec-1.");

        var thumbprint = jwk.ComputeThumbprint();
        // end-snippet

        Assert.Equal("EC", jwk.KeyType);
        // The key is RFC 7515 appendix A.3's ES256 public key. The expected value is its
        // RFC 7638 thumbprint, computed apart from this library with Node.js:
        // crypto.createHash("sha256").update(json).digest("base64url"), where json is
        // {"crv":"P-256","kty":"EC","x":"<x>","y":"<y>"} with the key's x and y.
        Assert.Equal("oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U", thumbprint);
    }

    [Fact]
    public async Task SiteKeysImportJwksSample_Runs()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();
        var document = JsonElement.Parse(
            """
            {
              "keys": [
                {
                  "kty": "EC",
                  "kid": "ec-1",
                  "crv": "P-256",
                  "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                  "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
                }
              ]
            }
            """
        );

        // begin-snippet: SiteKeysImportJwks
        var projections = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypes = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        if (
            !projections.TryReadJsonWebKeySet(
                document,
                JsonWebKeySetReadMode.Strict,
                out var keySet
            )
            || !projections.TryImportPublicKeys(
                keyTypes,
                keySet,
                JsonWebKeySetReadMode.Strict,
                out var publicKeys
            )
        )
            throw new InvalidOperationException("The JWK Set is not valid.");
        // end-snippet

        var publicKey = Assert.Single(publicKeys);
        Assert.Equal("ec-1", publicKey.KeyId);
        var asymmetricKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(publicKey);
        Assert.False(asymmetricKey.HasPrivateKey);
    }

    [Fact]
    public async Task SiteKeysRemoteSample_Runs()
    {
        var region = KeyValuePair.Create<string, string?>(
            "SecretProtection:RemoteKeyProviders:AwsKms:Region",
            "us-west-2"
        );
        var tagPrefix = KeyValuePair.Create<string, string?>(
            "SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix",
            "contoso"
        );
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection([region, tagPrefix])
            .Build();

        // begin-snippet: SiteKeysRemote
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
        await using var provider = services.BuildServiceProvider();

        var remote = provider.GetRequiredService<IRemoteKeyDescriptorCatalog>();
        var hasAwsKms = remote.TryGetProvider(
            RemoteKeyProviderNames.AwsKms,
            out var awsKms
        );
        // end-snippet

        Assert.True(hasAwsKms);
        Assert.NotNull(awsKms);
        Assert.True(awsKms.CreatesKeys);
    }
}
