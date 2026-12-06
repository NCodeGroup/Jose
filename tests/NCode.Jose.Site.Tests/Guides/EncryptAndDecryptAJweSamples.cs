// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Exceptions;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class EncryptAndDecryptAJweSamples
{
    private const string Payload = """{"ssn":"123-45-6789"}""";

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task SiteJweRsaOaepSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJweRsaOaep
        using var rsa = RSA.Create(2048);
        var recipientKey = keyFactory.CreateRsa(new KeyMetadata { KeyId = "rsa-1" }, rsa);

        if (
            !algorithms.TryGetKeyManagementAlgorithm("RSA-OAEP-256", out var rsaOaep256)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                "A256GCM",
                out var a256Gcm
            )
        )
            throw new InvalidOperationException(
                "RSA-OAEP-256 or A256GCM is not registered."
            );

        var encoder = serializer.CreateEncoder(
            new JoseEncryptionOptions(
                new JoseEncryptionCredentials(recipientKey, rsaOaep256, a256Gcm)
            )
        );
        var token = await encoder.EncodeAsync(
            """{"ssn":"123-45-6789"}""",
            cancellationToken
        );
        // end-snippet

        // begin-snippet: SiteJweDecrypt
        var payload = await serializer.DecodeAsync(
            token,
            recipientKey,
            cancellationToken
        );
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(Payload, payload);
        Assert.Equal(5, parts.Length);
    }

    [Fact]
    public async Task SiteJweDirectSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJweDirect
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var contentKey = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "aes-1" },
            keyBytes
        );

        if (
            !algorithms.TryGetKeyManagementAlgorithm("dir", out var direct)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                "A256GCM",
                out var a256Gcm
            )
            || !algorithms.TryGetCompressionAlgorithm("DEF", out var deflate)
        )
            throw new InvalidOperationException("dir, A256GCM or DEF is not registered.");

        var encoder = serializer.CreateEncoder(
            new JoseEncryptionOptions(
                new JoseEncryptionCredentials(contentKey, direct, a256Gcm, deflate)
            )
        );
        var token = await encoder.EncodeAsync(
            """{"ssn":"123-45-6789"}""",
            cancellationToken
        );
        var payload = await serializer.DecodeAsync(token, contentKey, cancellationToken);
        // end-snippet

        Assert.Equal(Payload, payload);
    }

    [Fact]
    public async Task SiteJwePasswordSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwePassword
        const string password = "correct horse battery staple";
        var passwordKey = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "backup" },
            password
        );

        if (
            !algorithms.TryGetKeyManagementAlgorithm("PBES2-HS512+A256KW", out var pbes2)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                "A256CBC-HS512",
                out var a256CbcHs512
            )
        )
            throw new InvalidOperationException(
                "PBES2 or A256CBC-HS512 is not registered."
            );

        var encoder = serializer.CreateEncoder(
            new JoseEncryptionOptions(
                new JoseEncryptionCredentials(passwordKey, pbes2, a256CbcHs512)
            )
        );
        var token = await encoder.EncodeAsync(
            """{"ssn":"123-45-6789"}""",
            cancellationToken
        );
        var payload = await serializer.DecodeAsync(token, passwordKey, cancellationToken);
        // end-snippet

        Assert.Equal(Payload, payload);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheKeyDiffers_ThrowsJoseEncryptionException()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetKeyManagementAlgorithm("RSA-OAEP-256", out var rsaOaep256))
            Assert.Fail("RSA-OAEP-256 is not registered.");
        if (
            !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
        )
            Assert.Fail("A256GCM is not registered.");
        using var rsa = RSA.Create(2048);
        using var otherRsa = RSA.Create(2048);
        var key = keyFactory.CreateRsa(new KeyMetadata { KeyId = "rsa-1" }, rsa);
        var wrongKey = keyFactory.CreateRsa(
            new KeyMetadata { KeyId = "rsa-1" },
            otherRsa
        );
        var token = await serializer
            .CreateEncoder(
                new JoseEncryptionOptions(
                    new JoseEncryptionCredentials(key, rsaOaep256, a256Gcm)
                )
            )
            .EncodeAsync(Payload, CancellationToken.None);

        await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await serializer.DecodeAsync(token, wrongKey, CancellationToken.None)
        );
    }
}
