// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

public sealed class DefaultValidationKeyResolverTests : IAsyncLifetime, IDisposable
{
    private ServiceProvider ServiceProvider { get; }
    private X509Certificate2 Certificate { get; }

    public DefaultValidationKeyResolverTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=resolver",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        Certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddMinutes(10)
        );

        CertificateKey = ServiceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .Create(new KeyMetadata { KeyId = "certificate-key" }, Certificate);
        OtherKey = ServiceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "other-key" }, new byte[32]);
        SecretKeys = ServiceProvider
            .GetRequiredService<ISecretKeyCollectionFactory>()
            .Create([OtherKey, CertificateKey]);
    }

    private SecretKey CertificateKey { get; }

    private SecretKey OtherKey { get; }

    private ISecretKeyCollection SecretKeys { get; }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    public void Dispose() => Certificate.Dispose();

    private IEnumerable<SecretKey> Resolve(string name, string thumbprint) =>
        DefaultValidationKeyResolver.ResolveValidationKeys(
            JoseProtectionTypes.Jws,
            new JsonObject { ["alg"] = "RS256", [name] = thumbprint }.Deserialize<JsonElement>(),
            SecretKeys
        );

    [Theory]
    [InlineData(JoseClaimNames.Header.X5t, "SHA1")]
    [InlineData(JoseClaimNames.Header.X5tS256, "SHA256")]
    public void ResolveValidationKeys_WhenThumbprintMatchesACertificate_ResolvesItsKey(
        string name,
        string hashAlgorithm
    )
    {
        var thumbprint = BinaryTextEncoding.EncodeToString(
            Certificate.GetCertHash(new HashAlgorithmName(hashAlgorithm)),
            BinaryTextFormat.Base64UrlStrict
        );

        Assert.Same(CertificateKey, Assert.Single(Resolve(name, thumbprint)));
    }

    // A thumbprint that differs from the certificate's hash in its last byte alone selects no certificate's key, so
    // the resolver falls back to every key the header's algorithm allows.
    [Theory]
    [InlineData(JoseClaimNames.Header.X5t, "SHA1")]
    [InlineData(JoseClaimNames.Header.X5tS256, "SHA256")]
    public void ResolveValidationKeys_WhenThumbprintDiffersInItsLastByte_FallsBackToEveryKey(
        string name,
        string hashAlgorithm
    )
    {
        var hash = Certificate.GetCertHash(new HashAlgorithmName(hashAlgorithm));
        hash[^1] ^= 0x01;
        var thumbprint = BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64UrlStrict);

        var keys = Resolve(name, thumbprint);

        Assert.Equal<SecretKey>([OtherKey, CertificateKey], keys);
    }

    // Only a key that holds a certificate is compared with a thumbprint: an asymmetric key without one is passed over.
    [Fact]
    public void ResolveValidationKeys_WhenAnAsymmetricKeyHoldsNoCertificate_ResolvesTheCertificatesKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keyWithoutCertificate = ServiceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "ecc-key" }, ecdsa);
        var secretKeys = ServiceProvider
            .GetRequiredService<ISecretKeyCollectionFactory>()
            .Create([keyWithoutCertificate, OtherKey, CertificateKey]);
        var thumbprint = BinaryTextEncoding.EncodeToString(
            Certificate.GetCertHash(HashAlgorithmName.SHA256),
            BinaryTextFormat.Base64UrlStrict
        );
        var header = new JsonObject
        {
            ["alg"] = "RS256",
            [JoseClaimNames.Header.X5tS256] = thumbprint,
        }.Deserialize<JsonElement>();

        var keys = DefaultValidationKeyResolver.ResolveValidationKeys(
            JoseProtectionTypes.Jws,
            header,
            secretKeys
        );

        Assert.Same(CertificateKey, Assert.Single(keys));
    }

    // A header that names no key leaves every key whose use and algorithm, where it declares them, are the token's.
    [Fact]
    public void ResolveValidationKeys_WhenTheHeaderNamesNoKey_ResolvesTheKeysOfItsUseAndAlgorithm()
    {
        var factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var encryptionKey = factory.CreateSymmetric(
            new KeyMetadata { KeyId = "encryption-key", Use = SecretKeyUses.Encryption },
            new byte[32]
        );
        var otherAlgorithmKey = factory.CreateSymmetric(
            new KeyMetadata { KeyId = "hs256-key", Algorithm = "HS256" },
            new byte[32]
        );
        var signatureKey = factory.CreateSymmetric(
            new KeyMetadata
            {
                KeyId = "signature-key",
                Use = SecretKeyUses.Signature,
                Algorithm = "RS256",
            },
            new byte[32]
        );
        var secretKeys = ServiceProvider
            .GetRequiredService<ISecretKeyCollectionFactory>()
            .Create([encryptionKey, OtherKey, otherAlgorithmKey, signatureKey]);
        var header = new JsonObject { ["alg"] = "RS256" }.Deserialize<JsonElement>();

        SecretKey[] resolved =
        [
            .. DefaultValidationKeyResolver.ResolveValidationKeys(
                JoseProtectionTypes.Jws,
                header,
                secretKeys
            ),
        ];

        Assert.Equal(2, resolved.Length);
        Assert.Contains(OtherKey, resolved);
        Assert.Contains(signatureKey, resolved);
    }

    // A thumbprint is read from the token's header: one that is not base64url, or that decodes to a digest of another
    // size, refuses the token.
    [Theory]
    [InlineData(JoseClaimNames.Header.X5t, "!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    [InlineData(JoseClaimNames.Header.X5t, "AAAA")]
    [InlineData(JoseClaimNames.Header.X5t, "AAAAA")]
    [InlineData(JoseClaimNames.Header.X5t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData(JoseClaimNames.Header.X5tS256, "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    [InlineData(JoseClaimNames.Header.X5tS256, "AAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public void ResolveValidationKeys_WhenThumbprintIsNotADigest_Throws(
        string name,
        string thumbprint
    )
    {
        var exception = Assert.Throws<JwtValidationException>(() => Resolve(name, thumbprint));

        Assert.Equal(
            $"The '{name}' header is not a base64url-encoded certificate thumbprint.",
            exception.Message
        );
    }
}
