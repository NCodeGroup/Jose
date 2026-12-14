// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class SdJwtSamples
{
    private sealed class Parties : IAsyncDisposable
    {
        public Parties()
        {
            var services = new ServiceCollection();
            services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary().AddSdJwt();
            Provider = services.BuildServiceProvider();

            var keyFactory = Provider.GetRequiredService<ISecretKeyFactory>();
            IssuerKey = keyFactory.CreateEcc(
                new KeyMetadata { KeyId = "issuer" },
                IssuerEcdsa
            );
            HolderKey = keyFactory.CreateEcc(
                new KeyMetadata { KeyId = "holder" },
                HolderEcdsa
            );
            var algorithms = Provider
                .GetRequiredService<IAlgorithmCollectionProvider>()
                .Collection;
            if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
                Assert.Fail("ES256 is not registered.");
            IssuerCredentials = new JoseSigningCredentials(IssuerKey, es256);
            HolderCredentials = new JoseSigningCredentials(HolderKey, es256);

            var projections = Provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
            if (!projections.TryGet(HolderKey.KeyType, out var projection))
                Assert.Fail($"No JSON Web Key form for {HolderKey.KeyType}.");
            var exported = projection.ExportPublicKey(HolderKey);
            Assert.NotNull(exported);
            HolderJwk = exported;
        }

        private ECDsa IssuerEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        private ECDsa HolderEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public ServiceProvider Provider { get; }

        public SecretKey IssuerKey { get; }

        public SecretKey HolderKey { get; }

        public JoseSigningCredentials IssuerCredentials { get; }

        public JoseSigningCredentials HolderCredentials { get; }

        public JsonWebKey HolderJwk { get; }

        public async ValueTask DisposeAsync()
        {
            await Provider.DisposeAsync();
            IssuerEcdsa.Dispose();
            HolderEcdsa.Dispose();
        }
    }

    private static ValueTask<SelectiveDisclosureJwt> IssueAsync(
        Parties parties,
        CancellationToken cancellationToken
    ) =>
        parties
            .Provider.GetRequiredService<ISdJwtIssuer>()
            .IssueAsync(
                new SdJwtIssuanceOptions
                {
                    SigningCredentials = parties.IssuerCredentials,
                    Claims = JsonElement.Parse(
                        """
                        {
                          "iss": "https://issuer.example",
                          "given_name": "Alice",
                          "family_name": "Smith",
                          "birthdate": "1990-04-01"
                        }
                        """
                    ),
                    DisclosablePaths = ["/given_name", "/family_name", "/birthdate"],
                    HolderKey = parties.HolderJwk,
                },
                cancellationToken
            );

    [Fact]
    public async Task SiteSdJwtServicesSample_Runs()
    {
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        // begin-snippet: SiteSdJwtServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary().AddSdJwt();
        await using var provider = services.BuildServiceProvider();

        var issuer = provider.GetRequiredService<ISdJwtIssuer>();
        var holder = provider.GetRequiredService<ISdJwtHolder>();
        var verifier = provider.GetRequiredService<ISdJwtVerifier>();
        // end-snippet
    }

    [Fact]
    public async Task SiteSdJwtIssueSample_Runs()
    {
        await using var parties = new Parties();
        var issuer = parties.Provider.GetRequiredService<ISdJwtIssuer>();
        var issuerCredentials = parties.IssuerCredentials;
        var holderJwk = parties.HolderJwk;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtIssue
        var sdJwt = await issuer.IssueAsync(
            new SdJwtIssuanceOptions
            {
                SigningCredentials = issuerCredentials,
                Claims = JsonElement.Parse(
                    """
                    {
                      "iss": "https://issuer.example",
                      "given_name": "Alice",
                      "family_name": "Smith",
                      "birthdate": "1990-04-01"
                    }
                    """
                ),
                DisclosablePaths = ["/given_name", "/family_name", "/birthdate"],
                HolderKey = holderJwk,
            },
            cancellationToken
        );
        var issued = sdJwt.ToString();
        // end-snippet

        var parts = issued.Split('~');

        Assert.Equal(3, sdJwt.Disclosures.Length);
        Assert.Equal(5, parts.Length);
    }

    [Fact]
    public async Task SiteSdJwtPresentSample_Runs()
    {
        await using var parties = new Parties();
        var holder = parties.Provider.GetRequiredService<ISdJwtHolder>();
        var holderCredentials = parties.HolderCredentials;
        var issued = (await IssueAsync(parties, CancellationToken.None)).ToString();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtPresent
        var sdJwt = holder.Parse(issued);
        var birthdate = holder
            .ResolveDisclosures(sdJwt)
            .Where(claim => claim.Path == "/birthdate")
            .Select(claim => claim.Disclosure);

        var presentation = await holder.CreatePresentationAsync(
            new SdJwtPresentationOptions
            {
                SdJwt = sdJwt,
                Disclosures = [.. birthdate],
                KeyBinding = new SdJwtKeyBindingOptions
                {
                    SigningCredentials = holderCredentials,
                    Audience = "https://verifier.example",
                    Nonce = "n-0S6_WzA2Mj",
                },
            },
            cancellationToken
        );
        // end-snippet

        var parsed = holder.Parse(presentation);

        Assert.True(parsed.HasKeyBinding);
        Assert.Single(parsed.Disclosures);
    }

    [Fact]
    public async Task SiteSdJwtVerifySample_Runs()
    {
        await using var parties = new Parties();
        var holder = parties.Provider.GetRequiredService<ISdJwtHolder>();
        var verifier = parties.Provider.GetRequiredService<ISdJwtVerifier>();
        var issuerKey = parties.IssuerKey;
        var sdJwt = await IssueAsync(parties, CancellationToken.None);
        var presentation = await holder.CreatePresentationAsync(
            new SdJwtPresentationOptions
            {
                SdJwt = sdJwt,
                Disclosures =
                [
                    .. sdJwt.Disclosures.Where(d => d.ClaimName == "birthdate"),
                ],
                KeyBinding = new SdJwtKeyBindingOptions
                {
                    SigningCredentials = parties.HolderCredentials,
                    Audience = "https://verifier.example",
                    Nonce = "n-0S6_WzA2Mj",
                },
            },
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtVerify
        var result = await verifier.VerifyAsync(
            presentation,
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = new JwtValidationParameters
                {
                    ValidSignatureAlgorithms = ["ES256"],
                }
                    .UseValidationKeys([issuerKey])
                    .ValidateIssuer("https://issuer.example"),
                KeyBinding = new SdJwtKeyBindingRequirement
                {
                    Audience = "https://verifier.example",
                    Nonce = "n-0S6_WzA2Mj",
                    ValidSignatureAlgorithms = ["ES256"],
                    MaxAge = TimeSpan.FromMinutes(5),
                },
            },
            cancellationToken
        );
        if (!result.IsValid)
            throw new UnauthorizedAccessException(
                $"Presentation refused: {result.FailureCode}"
            );

        var birthdate = result.Claims.GetProperty("birthdate").GetString();
        var hasName = result.Claims.TryGetProperty("given_name", out _);
        // end-snippet

        Assert.Equal("1990-04-01", birthdate);
        Assert.False(hasName);
    }

    private const string CredentialClaims = """
        {
          "iss": "https://issuer.example",
          "vct": "https://credentials.example/identity",
          "given_name": "Alice"
        }
        """;

    private sealed class IssuerMetadataHandler(string keySet) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            var content = new StringContent(
                $$"""{"issuer":"https://issuer.example","jwks":{{keySet}}}""",
                SecureEncoding.UTF8
            );
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = content,
            };
            return Task.FromResult(response);
        }
    }

    private static ValueTask<SelectiveDisclosureJwt> IssueCredentialAsync(
        Parties parties,
        string claims,
        CancellationToken cancellationToken
    ) =>
        parties
            .Provider.GetRequiredService<ISdJwtIssuer>()
            .IssueAsync(
                new SdJwtIssuanceOptions
                {
                    SigningCredentials = parties.IssuerCredentials,
                    Claims = JsonElement.Parse(claims),
                    DisclosablePaths = ["/given_name"],
                    Profile = SdJwtProfiles.SdJwtVc,
                },
                cancellationToken
            );

    private static ServiceProvider CreateMetadataProvider(Parties parties)
    {
        var projections =
            parties.Provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        if (!projections.TryGet(parties.IssuerKey.KeyType, out var projection))
            Assert.Fail($"No JSON Web Key form for {parties.IssuerKey.KeyType}.");
        var publicKey = projection.ExportPublicKey(parties.IssuerKey);
        Assert.NotNull(publicKey);
        var keySet = $$"""{"keys":[{{publicKey.ToJsonString()}}]}""";

        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary().AddSdJwt();
        jose.AddDiscoveryLibrary()
            .AddProviderMetadataSource("issuer", options =>
            {
                options.Issuer = "https://issuer.example";
                options.Kind = ProviderMetadataKinds.JwtVcIssuer;
            });
        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() => new IssuerMetadataHandler(keySet));
        return services.BuildServiceProvider();
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreateCertificates()
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest(
            "CN=Root",
            rootKey,
            HashAlgorithmName.SHA256
        );
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var rootWithKey = rootRequest.CreateSelfSigned(
            now.AddDays(-1),
            now.AddDays(1)
        );

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            "CN=Example Issuer",
            leafKey,
            HashAlgorithmName.SHA256
        );
        var names = new SubjectAlternativeNameBuilder();
        names.AddUri(new Uri("https://issuer.example/vc"));
        leafRequest.CertificateExtensions.Add(names.Build());
        using var issued = leafRequest.Create(
            rootWithKey,
            now.AddHours(-1),
            now.AddHours(1),
            [1, 2]
        );
        var leaf = issued.CopyWithPrivateKey(leafKey);
        var root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
        return (root, leaf);
    }

    [Fact]
    public async Task SiteSdJwtVcIssueSample_Runs()
    {
        await using var parties = new Parties();
        var issuer = parties.Provider.GetRequiredService<ISdJwtIssuer>();
        var issuerCredentials = parties.IssuerCredentials;
        var holderJwk = parties.HolderJwk;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtVcIssue
        var credential = await issuer.IssueAsync(
            new SdJwtIssuanceOptions
            {
                SigningCredentials = issuerCredentials,
                Claims = JsonElement.Parse(
                    """
                    {
                      "iss": "https://issuer.example",
                      "vct": "https://credentials.example/identity",
                      "aka_vcts": ["urn:example:identity"],
                      "given_name": "Alice",
                      "status": {
                        "status_list": {
                          "idx": 0,
                          "uri": "https://issuer.example/statuslists/1"
                        }
                      }
                    }
                    """
                ),
                DisclosablePaths = ["/given_name"],
                HolderKey = holderJwk,
                Profile = SdJwtProfiles.SdJwtVc,
            },
            cancellationToken
        );
        // end-snippet

        Assert.Single(credential.Disclosures);
    }

    [Fact]
    public async Task SiteSdJwtVcIssuerMetadataSample_Runs()
    {
        var services = new ServiceCollection();

        // begin-snippet: SiteSdJwtVcIssuerMetadata
        var discovery = services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddDiscoveryLibrary();
        discovery.AddProviderMetadataSource("issuer", options =>
        {
            options.Issuer = "https://issuer.example";
            options.Kind = ProviderMetadataKinds.JwtVcIssuer;
        });
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
        Assert.Equal("https://issuer.example", source.Issuer);
    }

    [Fact]
    public async Task SiteSdJwtVcIssuerKeysSample_Runs()
    {
        await using var parties = new Parties();
        var presentation = (
            await IssueCredentialAsync(parties, CredentialClaims, CancellationToken.None)
        ).ToString();
        await using var provider = CreateMetadataProvider(parties);
        var verifier = provider.GetRequiredService<ISdJwtVerifier>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtVcIssuerKeys
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
        var result = await verifier.VerifyAsync(
            presentation,
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = new JwtValidationParameters
                {
                    ValidSignatureAlgorithms = ["ES256"],
                }
                    .UseProviderMetadataSources(source)
                    .ValidateIssuer(source.Issuer),
                Profile = SdJwtProfiles.SdJwtVc,
            },
            cancellationToken
        );
        // end-snippet

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal("https://credentials.example/identity", result.CredentialType);
    }

    [Fact]
    public async Task SiteSdJwtVcCertificateChainSample_Runs()
    {
        await using var parties = new Parties();
        var issuer = parties.Provider.GetRequiredService<ISdJwtIssuer>();
        var verifier = parties.Provider.GetRequiredService<ISdJwtVerifier>();
        var resolver = parties.Provider.GetRequiredService<IX509ChainKeyResolver>();
        var keyFactory = parties.Provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = parties
            .Provider.GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            Assert.Fail("ES256 is not registered.");
        var (root, leaf) = CreateCertificates();
        using var trustAnchor = root;
        using var issuerCertificate = leaf;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtVcCertificateChain
        var signingKey = keyFactory.Create(
            new KeyMetadata(),
            new X509Certificate2Collection { issuerCertificate, trustAnchor }
        );
        var credential = await issuer.IssueAsync(
            new SdJwtIssuanceOptions
            {
                SigningCredentials = new JoseSigningCredentials(signingKey, es256),
                Claims = JsonElement.Parse(
                    """
                    {
                      "iss": "https://issuer.example/vc",
                      "vct": "https://credentials.example/identity"
                    }
                    """
                ),
                Profile = SdJwtProfiles.SdJwtVc,
                IncludeCertificateChain = true,
            },
            cancellationToken
        );

        var result = await verifier.VerifyAsync(
            credential.ToString(),
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = new JwtValidationParameters
                {
                    ValidSignatureAlgorithms = ["ES256"],
                }.UseX509CertificateChain(resolver, [trustAnchor]),
                Profile = SdJwtProfiles.SdJwtVc,
            },
            cancellationToken
        );
        var issuerName = result.IssuerCertificateSubject;
        // end-snippet

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal("CN=Example Issuer", issuerName);
    }

    [Fact]
    public async Task SiteSdJwtVcTypeMetadataSample_Runs()
    {
        await using var parties = new Parties();
        var verifier = parties.Provider.GetRequiredService<ISdJwtVerifier>();
        var issuerKey = parties.IssuerKey;
        var typeMetadata = SecureEncoding.UTF8.GetBytes(
            """{"vct":"https://credentials.example/identity","name":"Identity"}"""
        );
        var hash = SHA256.HashData(typeMetadata);
        var integrity =
            "sha256-" + BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64);
        var claims = $$"""
            {
              "iss": "https://issuer.example",
              "vct": "https://credentials.example/identity",
              "vct#integrity": "{{integrity}}",
              "aka_vcts": ["urn:example:identity"],
              "given_name": "Alice"
            }
            """;
        var presentation = (
            await IssueCredentialAsync(parties, claims, CancellationToken.None)
        ).ToString();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtVcTypeMetadata
        var result = await verifier.VerifyAsync(
            presentation,
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = new JwtValidationParameters
                {
                    ValidSignatureAlgorithms = ["ES256"],
                }.UseValidationKeys([issuerKey]),
                Profile = SdJwtProfiles.SdJwtVc,
                TypeMetadataDocument = typeMetadata,
            },
            cancellationToken
        );

        const string requested = "urn:example:identity";
        var isRequestedType =
            result.IsValid
            && (
                result.CredentialType == requested
                || result.CredentialTypeAliases.Contains(requested)
            );
        // end-snippet

        Assert.True(isRequestedType, result.FailureReason);
    }
}
