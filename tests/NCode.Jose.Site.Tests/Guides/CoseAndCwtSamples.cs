// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class CoseAndCwtSamples
{
    private static DateTimeOffset StartTime { get; } =
        new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task SiteCoseServicesSample_Runs()
    {
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        // begin-snippet: SiteCoseServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
        await using var provider = services.BuildServiceProvider();

        var serializer = provider.GetRequiredService<ICoseSerializer>();
        var issuer = provider.GetRequiredService<ICwtIssuer>();
        var validator = provider.GetRequiredService<ICwtValidator>();
        // end-snippet
    }

    [Fact]
    public async Task SiteCoseSign1Sample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<ICoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteCoseSign1
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );

        var content = "Hello"u8.ToArray();
        var message = await serializer.EncodeSign1Async(
            content,
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            cancellationToken
        );

        var verified = serializer.Verify(
            message,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [verificationKey],
            }
        );
        // end-snippet

        Assert.Equal(CoseMessageType.Sign1, verified.MessageType);
        var verifiedContent = verified.Content.ToArray();
        Assert.Equal(content, verifiedContent);
    }

    [Fact]
    public async Task SiteCoseX509Sign1Sample_Runs()
    {
        // A fixed clock, so the certificates' validity doesn't depend on the day the test runs.
        var time = new FakeTimeProvider(StartTime);
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(time);
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
        await using var provider = services.BuildServiceProvider();
        var serializer = provider.GetRequiredService<ICoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var cancellationToken = CancellationToken.None;

        var now = time.GetUtcNow();

        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest(
            "CN=Example Root",
            rootKey,
            HashAlgorithmName.SHA256
        );
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using var trustAnchor = X509CertificateLoader.LoadCertificate(root.RawData);

        using var deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var deviceRequest = new CertificateRequest(
            "CN=Device",
            deviceKey,
            HashAlgorithmName.SHA256
        );
        using var issuedDevice = deviceRequest.Create(
            root,
            now.AddDays(-1),
            now.AddDays(7),
            RandomNumberGenerator.GetBytes(8)
        );
        using var device = issuedDevice.CopyWithPrivateKey(deviceKey);
        var certificates = new X509Certificate2Collection { device, trustAnchor };

        // begin-snippet: SiteCoseX509Sign1
        // certificates holds the signer's certificate with its private key and its issuers'
        // certificates, as a PKCS#12 file loads; trustAnchor is the root the verifier trusts.
        var signingKey = keyFactory.Create(
            new KeyMetadata { KeyId = "device-1" },
            certificates
        );
        var message = await serializer.EncodeSign1Async(
            "Hello"u8.ToArray(),
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingParameters
            {
                CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
            },
            cancellationToken
        );

        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(trustAnchor);

        var verified = serializer.Verify(
            message,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [],
                CertificateChainPolicy = policy,
            }
        );
        // end-snippet

        var verifiedKey = Assert.IsAssignableFrom<AsymmetricSecretKey>(verified.Key);
        Assert.Equal(device.RawData, verifiedKey.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task SiteCoseMac0Sample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<ICoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();

        // begin-snippet: SiteCoseMac0
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var macKey = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "mac-1" },
            keyBytes
        );

        var content = "Hello"u8.ToArray();
        var message = serializer.EncodeMac0(
            content,
            new CoseCredentials(macKey, CoseAlgorithms.HmacSha256),
            new CoseEncodingParameters()
        );

        var verified = serializer.Verify(
            message,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
                Keys = [macKey],
            }
        );
        // end-snippet

        Assert.Equal(CoseMessageType.Mac0, verified.MessageType);
        var verifiedContent = verified.Content.ToArray();
        Assert.Equal(content, verifiedContent);
    }

    [Fact]
    public async Task SiteCoseCountersignSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<ICoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var cancellationToken = CancellationToken.None;

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var message = await serializer.EncodeSign1Async(
            "Hello"u8.ToArray(),
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            cancellationToken
        );

        // begin-snippet: SiteCoseCountersign
        using var notaryEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var notaryKey = keyFactory.CreateEcc(
            new KeyMetadata { KeyId = "notary-1" },
            notaryEcdsa
        );
        var notaryPublicKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "notary-1" },
            notaryEcdsa
        );

        // The message keeps its signature, and the notary's countersignature is added to it.
        var countersigned = await serializer.CountersignAsync(
            message,
            new CoseSigner(new CoseCredentials(notaryKey, CoseAlgorithms.Es256)),
            new CoseCountersigningParameters(),
            cancellationToken
        );

        // Each countersignature is verified and reported on its own.
        var results = serializer.VerifyCountersignatures(
            countersigned,
            new CoseCountersignatureParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [notaryPublicKey],
            }
        );
        // end-snippet

        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Message, result.Target);
    }

    [Fact]
    public async Task SiteCoseStandaloneCountersignSample_Runs()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<ICoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var cancellationToken = CancellationToken.None;

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var message = await serializer.EncodeSign1Async(
            "Hello"u8.ToArray(),
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            cancellationToken
        );

        // begin-snippet: SiteCoseStandaloneCountersign
        using var notaryEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var notaryKey = keyFactory.CreateEcc(
            new KeyMetadata { KeyId = "notary-1" },
            notaryEcdsa
        );
        var notaryPublicKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "notary-1" },
            notaryEcdsa
        );

        // The notary returns its countersignature alone, under CBOR tag 19.
        var countersignature = await serializer.CountersignStandaloneAsync(
            message,
            new CoseSigner(new CoseCredentials(notaryKey, CoseAlgorithms.Es256)),
            new CoseCountersigningParameters(),
            cancellationToken
        );

        // The verifier names the layer it counters, here the message body.
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [notaryPublicKey],
        };
        var result = serializer.VerifyStandaloneCountersignature(
            message,
            countersignature,
            CoseCountersignatureTarget.Message,
            parameters
        );

        // A holder adds the countersignature to the same layer of the message.
        var attached = serializer.AttachCountersignature(
            message,
            countersignature,
            CoseCountersignatureTarget.Message,
            untaggedMessageType: null
        );
        // end-snippet

        Assert.True(result.IsVerified);
        var results = serializer.VerifyCountersignatures(attached, parameters);
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task SiteCwtIssueAndValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var issuer = provider.GetRequiredService<ICwtIssuer>();
        var validator = provider.GetRequiredService<ICwtValidator>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteCwtIssue
        var now = TimeProvider.System.GetUtcNow();
        var token = await issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256),
                Issuer = "coap://as.example.com",
                Subject = "erikw",
                Audiences = ["coap://light.example.com"],
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(5),
            },
            cancellationToken
        );
        // end-snippet

        // begin-snippet: SiteCwtValidate
        var result = await validator.ValidateAsync(
            token,
            new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidationKeys = [verificationKey],
                ValidIssuers = ["coap://as.example.com"],
                ValidAudiences = ["coap://light.example.com"],
            },
            cancellationToken
        );
        if (!result.IsValid || result.Claims is null)
            throw new UnauthorizedAccessException($"CWT refused: {result.FailureCode}");

        var subject = result.Claims.Subject;
        // end-snippet

        Assert.Equal("erikw", subject);
    }

    [Fact]
    public async Task SiteCwtFailureCodeSample_Runs()
    {
        await using var provider = CreateProvider();
        var issuer = provider.GetRequiredService<ICwtIssuer>();
        var validator = provider.GetRequiredService<ICwtValidator>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );
        var now = TimeProvider.System.GetUtcNow();
        var token = await issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256),
                Issuer = "coap://attacker.example",
                Audiences = ["coap://light.example.com"],
                IssuedAt = now,
                ExpiresAt = now.AddMinutes(5),
            },
            CancellationToken.None
        );
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidationKeys = [verificationKey],
            ValidIssuers = ["coap://as.example.com"],
            ValidAudiences = ["coap://light.example.com"],
        };
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteCwtFailureCode
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedForIssuer =
            !result.IsValid
            && result.FailureCode == CwtValidationFailureCodes.InvalidIssuer;
        // end-snippet

        Assert.True(refusedForIssuer);
        Assert.Null(result.Claims);
    }

    [Fact]
    public async Task SiteCwtCountersignSample_Runs()
    {
        await using var provider = CreateProvider();
        var issuer = provider.GetRequiredService<ICwtIssuer>();
        var validator = provider.GetRequiredService<ICwtValidator>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );
        using var notaryEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var notaryKey = keyFactory.CreateEcc(
            new KeyMetadata { KeyId = "notary-1" },
            notaryEcdsa
        );
        var notaryPublicKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "notary-1" },
            notaryEcdsa
        );
        var cancellationToken = CancellationToken.None;
        var now = TimeProvider.System.GetUtcNow();
        var token = await issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256),
                Issuer = "coap://as.example.com",
                ExpiresAt = now.AddMinutes(5),
            },
            cancellationToken
        );

        // begin-snippet: SiteCwtCountersign
        // The notary countersigns the token, which keeps its CWT tag.
        var countersigned = await issuer.CountersignAsync(
            token,
            new CwtCountersigningParameters
            {
                Countersigner = new CoseSigner(
                    new CoseCredentials(notaryKey, CoseAlgorithms.Es256)
                ),
            },
            cancellationToken
        );

        // The validator accepts the token only when a countersigner it names countersigned it.
        var result = await validator.ValidateAsync(
            countersigned,
            new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidationKeys = [verificationKey],
                ValidIssuers = ["coap://as.example.com"],
                Countersignatures = new CwtCountersignaturePolicy
                {
                    ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                    Keys = [notaryPublicKey],
                },
            },
            cancellationToken
        );
        // end-snippet

        Assert.True(result.IsValid);
        Assert.True(Assert.Single(result.Countersignatures).IsVerified);
    }
}
